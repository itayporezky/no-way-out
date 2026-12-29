package lock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/itayporezky/no-way-out/internal/fakeaws"
	"github.com/itayporezky/no-way-out/internal/guest"
)

var (
	ctx     = context.Background()
	expires = time.Date(2030, 1, 31, 12, 0, 0, 0, time.UTC)
)

func take(t *testing.T, bucket *fakeaws.S3, labID string, want int) {
	t.Helper()
	if slot, err := Take(ctx, bucket, "data", labID, expires); err != nil || slot != want {
		t.Fatalf("%s got slot %d, %v, want slot %d", labID, slot, err, want)
	}
}

// The number of slots and their addresses are written down here, in terraform/lab and in
// terraform/hub, because OpenTofu cannot read Go. They must stay the same.
func TestSlotsFitTerraform(t *testing.T) {
	addresses := strings.Replace(Addresses(7).String(), ".7.", ".${var.slot}.", 1)
	for file, want := range map[string]string{
		"lab/variables.tf": fmt.Sprintf("contains(range(1, %d), var.slot)", Slots+1),
		"lab/network.tf":   fmt.Sprintf("cidr_block = %q", addresses),
		"hub/network.tf":   `cidr_ipv4         = "10.20.0.0/16"`,
	} {
		text, err := os.ReadFile("../../terraform/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(text), want) {
			t.Errorf("terraform/%s has no %q", file, want)
		}
	}
	if guest.MostTunnels != 2*Slots {
		t.Errorf("%d tunnels for %d labs with two machines each", guest.MostTunnels, Slots)
	}
}

// holders shows who has which slot, such as "1:lab-a 3:lab-b".
func holders(t *testing.T, bucket *fakeaws.S3) string {
	t.Helper()
	taken, err := List(ctx, bucket, "data")
	if err != nil {
		t.Fatal(err)
	}
	var list []string
	for _, lock := range taken {
		list = append(list, fmt.Sprintf("%d:%s", lock.Slot, lock.LabID))
	}
	return strings.Join(list, " ")
}

func TestEveryLabGetsTheFirstFreeSlot(t *testing.T) {
	bucket := &fakeaws.S3{}
	if slot, err := Take(ctx, bucket, "data", "lab-a", expires.Add(time.Millisecond)); slot != 1 || err != nil {
		t.Fatalf("got slot %d, %v", slot, err)
	}
	// docs/parallel.md and experiments/02-kill.sh know this file, so its form is fixed
	if got, want := bucket.Files["lab/slots/1.json"], `{"lab_id":"lab-a","expires_at":"2030-01-31T12:00:00Z","slot":1}`; got != want {
		t.Errorf("lock file is %s, want %s", got, want)
	}
	take(t, bucket, "lab-b", 2)
	take(t, bucket, "lab-c", 3)
	// As when the first answer got lost and the write was sent again
	take(t, bucket, "lab-b", 2)

	if released, err := Release(ctx, bucket, "data", "lab-b"); !released || err != nil {
		t.Errorf("releasing for lab-b gave %v, %v", released, err)
	}
	take(t, bucket, "lab-d", 2)
	if got, want := holders(t, bucket), "1:lab-a 2:lab-d 3:lab-c"; got != want {
		t.Errorf("slots are %q, want %q", got, want)
	}
	if _, err := Take(ctx, bucket, "data", "", expires); err == nil {
		t.Error("a lab without a name got a slot")
	}
}

func TestFullHouse(t *testing.T) {
	bucket := &fakeaws.S3{}
	for slot := 1; slot <= Slots; slot++ {
		take(t, bucket, fmt.Sprintf("lab-%d", slot), slot)
	}
	before := holders(t, bucket)

	_, err := Take(ctx, bucket, "data", "one-too-many", expires)
	var full *FullError
	if !errors.As(err, &full) || len(full.Holders) != Slots || full.Holders[8].LabID != "lab-9" {
		t.Errorf("got %v, want to hear who has the %d slots", err, Slots)
	}
	if after := holders(t, bucket); after != before {
		t.Errorf("slots were %q and are now %q", before, after)
	}
}

// Twelve labs start in the same moment. Nine get a slot of their own, three get none.
func TestManyAtOnce(t *testing.T) {
	bucket := &fakeaws.S3{}
	slots := make([]int, 12)
	var all sync.WaitGroup
	for i := range slots {
		all.Go(func() {
			slot, err := Take(ctx, bucket, "data", fmt.Sprintf("lab-%d", i), expires)
			var full *FullError
			if err != nil && !errors.As(err, &full) {
				t.Errorf("lab-%d: %v", i, err)
			}
			slots[i] = slot
		})
	}
	all.Wait()

	slices.Sort(slots)
	if want := []int{0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9}; !slices.Equal(slots, want) {
		t.Errorf("slots are %v, want %v", slots, want)
	}
}

func TestReleaseOnlyRemovesOurOwnLock(t *testing.T) {
	bucket := &fakeaws.S3{}
	take(t, bucket, "lab-b", 1)

	if released, err := Release(ctx, bucket, "data", "lab-a"); released || err != nil {
		t.Errorf("releasing for lab-a gave %v, %v", released, err)
	}
	if got := holders(t, bucket); got != "1:lab-b" {
		t.Fatalf("lab-b lost its slot: %q", got)
	}
	if released, err := Release(ctx, bucket, "data", "lab-b"); !released || err != nil {
		t.Errorf("releasing for lab-b gave %v, %v", released, err)
	}
	if released, err := Release(ctx, bucket, "data", "lab-b"); released || err != nil {
		t.Errorf("releasing twice gave %v, %v", released, err)
	}
	if got := holders(t, bucket); got != "" {
		t.Errorf("all slots should be free, got %q", got)
	}
}

// One broken file must not keep the lab in another slot from ending.
func TestReleaseGoesOnAfterABrokenFile(t *testing.T) {
	bucket := &fakeaws.S3{}
	take(t, bucket, "lab-a", 1)
	take(t, bucket, "lab-b", 2)
	bucket.Files[key(1)] = "{"
	if released, err := Release(ctx, bucket, "data", "lab-b"); !released || err == nil {
		t.Errorf("got %v, %v, want a free slot and an error", released, err)
	}
	if _, left := bucket.Files[key(2)]; left || bucket.Files[key(1)] != "{" {
		t.Errorf("files are %v, want only the broken one", bucket.Files)
	}
}

// Between our read and our delete, lab-a goes and lab-b takes the slot.
func TestReleaseLosesARaceSafely(t *testing.T) {
	bucket := &fakeaws.S3{}
	take(t, bucket, "lab-a", 1)
	bucket.AfterGet = func() {
		bucket.Files = nil
		take(t, bucket, "lab-b", 1)
	}
	if released, err := Release(ctx, bucket, "data", "lab-a"); released || err == nil {
		t.Errorf("got %v, %v, want an error", released, err)
	}
	if got := holders(t, bucket); got != "1:lab-b" {
		t.Errorf("lab-b lost its slot: %q", got)
	}
}

// Somebody frees the slot while we ask for it. Then it is ours, and not "taken".
func TestSlotIsFreedMeanwhile(t *testing.T) {
	for _, answer := range []string{"PreconditionFailed", "ConditionalRequestConflict"} {
		bucket := &fakeaws.S3{}
		take(t, bucket, "lab-a", 1)
		bucket.DeletedMeanwhile = answer
		take(t, bucket, "lab-b", 1)
		if got := holders(t, bucket); got != "1:lab-b" {
			t.Errorf("%s: slots are %q", answer, got)
		}
	}
}

// Not being able to read a lock must never look like "the slot is free".
func TestErrorsAreNotAFreeSlot(t *testing.T) {
	for name, bucket := range map[string]*fakeaws.S3{
		"no answer":       {Fail: map[string]error{"GetObject": errors.New("access denied")}},
		"broken file":     {Files: map[string]string{key(3): "{"}},
		"empty file":      {Files: map[string]string{key(3): "{}"}},
		"of another slot": {Files: map[string]string{key(3): `{"lab_id":"lab-a","expires_at":"2030-01-31T12:00:00Z","slot":4}`}},
	} {
		if _, err := List(ctx, bucket, "data"); err == nil {
			t.Errorf("%s: List gave no error", name)
		}
		if _, err := Release(ctx, bucket, "data", "lab-a"); err == nil {
			t.Errorf("%s: Release gave no error", name)
		}
	}
	refused := &fakeaws.S3{Fail: map[string]error{"PutObject": errors.New("access denied")}}
	if _, err := Take(ctx, refused, "data", "lab-a", expires); err == nil {
		t.Error("Take gave no error")
	}
}

func TestAddresses(t *testing.T) {
	if first, last := Addresses(1).String(), Addresses(Slots).String(); first != "10.20.1.0/24" || last != "10.20.9.0/24" {
		t.Errorf("slots go from %s to %s", first, last)
	}
}
