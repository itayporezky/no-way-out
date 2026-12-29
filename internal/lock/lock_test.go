package lock

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/itayporezky/no-way-out/internal/fakeaws"
)

var expires = time.Date(2030, 1, 31, 12, 0, 0, 0, time.UTC)

func TestOnlyOneLabGetsTheLock(t *testing.T) {
	ctx, bucket := context.Background(), &fakeaws.S3{}

	if err := Take(ctx, bucket, "data", "lab-a", expires.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	// The other programs read this file, so its form is fixed
	if got, want := bucket.Files[Key], `{"lab_id":"lab-a","expires_at":"2030-01-31T12:00:00Z"}`; got != want {
		t.Errorf("lock file is %s, want %s", got, want)
	}

	var held *HeldError
	if err := Take(ctx, bucket, "data", "lab-b", expires); !errors.As(err, &held) || held.Holder.LabID != "lab-a" {
		t.Errorf("lab-b got %v, want to hear that lab-a has the lock", err)
	}
	// As when the first answer got lost and the write was sent again
	if err := Take(ctx, bucket, "data", "lab-a", expires); err != nil {
		t.Errorf("lab-a has the lock already, got %v", err)
	}
}

func TestReleaseOnlyRemovesOurOwnLock(t *testing.T) {
	ctx, bucket := context.Background(), &fakeaws.S3{}
	if err := Take(ctx, bucket, "data", "lab-b", expires); err != nil {
		t.Fatal(err)
	}

	if released, err := Release(ctx, bucket, "data", "lab-a"); released || err != nil {
		t.Errorf("releasing for lab-a gave %v, %v", released, err)
	}
	if lock, err := Read(ctx, bucket, "data"); err != nil || lock == nil || lock.LabID != "lab-b" {
		t.Fatalf("lab-b lost its lock: %v, %v", lock, err)
	}
	if released, err := Release(ctx, bucket, "data", "lab-b"); !released || err != nil {
		t.Errorf("releasing for lab-b gave %v, %v", released, err)
	}
	if lock, err := Read(ctx, bucket, "data"); lock != nil || err != nil {
		t.Errorf("the lock should be free, got %v, %v", lock, err)
	}
	if released, err := Release(ctx, bucket, "data", "lab-b"); released || err != nil {
		t.Errorf("releasing twice gave %v, %v", released, err)
	}
}

// Between our read and our delete, lab-a goes and lab-b takes the lock.
func TestReleaseLosesARaceSafely(t *testing.T) {
	ctx, bucket := context.Background(), &fakeaws.S3{}
	if err := Take(ctx, bucket, "data", "lab-a", expires); err != nil {
		t.Fatal(err)
	}
	bucket.AfterGet = func() {
		bucket.Files = nil
		if err := Take(ctx, bucket, "data", "lab-b", expires); err != nil {
			t.Fatal(err)
		}
	}
	if released, err := Release(ctx, bucket, "data", "lab-a"); released || err == nil {
		t.Errorf("got %v, %v, want an error", released, err)
	}
	if lock, _ := Read(ctx, bucket, "data"); lock == nil || lock.LabID != "lab-b" {
		t.Errorf("lab-b lost its lock, found %v", lock)
	}
}

// Not being able to read the lock must never look like "the lock is free".
func TestErrorsAreNotAFreeLock(t *testing.T) {
	ctx := context.Background()
	for name, bucket := range map[string]*fakeaws.S3{
		"no answer":   {Fail: map[string]error{"GetObject": errors.New("access denied")}},
		"broken file": {Files: map[string]string{Key: "{"}},
		"empty file":  {Files: map[string]string{Key: "{}"}},
	} {
		if _, err := Read(ctx, bucket, "data"); err == nil {
			t.Errorf("%s: Read gave no error", name)
		}
		if _, err := Release(ctx, bucket, "data", "lab-a"); err == nil {
			t.Errorf("%s: Release gave no error", name)
		}
	}
}
