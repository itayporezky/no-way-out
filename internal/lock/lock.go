// Package lock hands out the slots that labs run in. A slot is a number that decides a
// lab's addresses, so two labs in different slots never overlap. The lock of a slot is one
// small file in the data bucket that names the lab. S3 checks a condition and writes or
// deletes in one step, so two labs can never both get the same slot.
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-requests.html
package lock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

// Slots is how many labs can exist at the same time, in slots 1 to 9. The tightest limit
// is AWS's: 20 connections through the one tunnel endpoint, one for each machine. This is for
// labs with two machines: with three, 'range test' runs only six at once.
// docs/parallel.md has the sums.
const Slots = 9

// Addresses is the network of the lab in this slot.
func Addresses(slot int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 20, byte(slot), 0}), 24)
}

// key is where the lock of a slot is in the data bucket.
func key(slot int) string { return fmt.Sprintf("lab/slots/%d.json", slot) }

// Lock names the lab that has a slot.
type Lock struct {
	LabID     string    `json:"lab_id"`
	ExpiresAt time.Time `json:"expires_at"`
	Slot      int       `json:"slot"`
}

// S3 is every S3 call this package makes.
type S3 interface {
	GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	DeleteObject(context.Context, *s3.DeleteObjectInput, ...func(*s3.Options)) (*s3.DeleteObjectOutput, error)
}

// FullError means that other labs have all the slots.
type FullError struct{ Holders []Lock }

func (e *FullError) Error() string {
	var labs []string
	for _, holder := range e.Holders {
		labs = append(labs, fmt.Sprintf("%s until %s", holder.LabID, holder.ExpiresAt.Format(time.RFC3339)))
	}
	return fmt.Sprintf("all %d slots are taken: %s", Slots, strings.Join(labs, ", "))
}

// Take gets the first free slot for a lab, or returns a FullError.
func Take(ctx context.Context, client S3, bucket, labID string, expiresAt time.Time) (int, error) {
	if labID == "" {
		return 0, errors.New("no lab ID given")
	}
	var others []Lock
	for slot := 1; slot <= Slots; slot++ {
		// Whole seconds in UTC, so the file has the same time as the timer and the tags
		holder, err := takeSlot(ctx, client, bucket, Lock{LabID: labID, ExpiresAt: expiresAt.UTC().Truncate(time.Second), Slot: slot})
		if err != nil {
			return 0, fmt.Errorf("take slot %d: %w", slot, err)
		}
		if holder.LabID == labID {
			return slot, nil
		}
		others = append(others, holder)
	}
	return 0, &FullError{Holders: others}
}

// takeSlot writes the lock file, unless the slot has one, and returns who has the slot.
func takeSlot(ctx context.Context, client S3, bucket string, lock Lock) (Lock, error) {
	body, err := json.Marshal(lock)
	if err != nil {
		return Lock{}, err
	}
	for range 5 {
		_, err := client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:      aws.String(bucket),
			Key:         aws.String(key(lock.Slot)),
			Body:        bytes.NewReader(body),
			ContentType: aws.String("application/json"),
			IfNoneMatch: aws.String("*"), // only if there is no file yet
		})
		if err == nil {
			return lock, nil
		}
		// 412: there is a file. 409: somebody deleted it while we wrote.
		if code := errorCode(err); code != "PreconditionFailed" && code != "ConditionalRequestConflict" {
			return Lock{}, err
		}
		// The file can be our own: if the answer to a write that worked got lost, the SDK
		// sends the write again. So look at the name in it.
		holder, _, err := read(ctx, client, bucket, lock.Slot)
		if err != nil {
			return Lock{}, err
		}
		if holder != nil {
			return *holder, nil
		}
		// Free again since a moment ago, so try the same slot once more
	}
	return Lock{}, errors.New("it changes hands all the time, try again")
}

// List returns the slots that are taken, lowest first.
func List(ctx context.Context, client S3, bucket string) ([]Lock, error) {
	var taken []Lock
	for slot := 1; slot <= Slots; slot++ {
		lock, _, err := read(ctx, client, bucket, slot)
		if err != nil {
			return nil, err
		}
		if lock != nil {
			taken = append(taken, *lock)
		}
	}
	return taken, nil
}

// Release frees the slot of this lab, and reports whether it had one. Slots of other labs
// stay as they are, also the one that this lab had before. A slot that cannot be read is an
// error, but does not keep the lab from freeing its own.
func Release(ctx context.Context, client S3, bucket, labID string) (bool, error) {
	released := false
	var failed error
	for slot := 1; slot <= Slots; slot++ {
		lock, etag, err := read(ctx, client, bucket, slot)
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		if lock == nil || lock.LabID != labID {
			continue
		}
		_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket:  aws.String(bucket),
			Key:     aws.String(key(slot)),
			IfMatch: etag, // only the exact file we just read, never a newer lab's
		})
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("release slot %d: %w", slot, err))
			continue
		}
		released = true
	}
	return released, failed
}

// read returns the lock of a slot and the tag of its file, or nil if the slot is free.
func read(ctx context.Context, client S3, bucket string, slot int) (*Lock, *string, error) {
	object, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key(slot))})
	if errorCode(err) == "NoSuchKey" {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read the lock of slot %d: %w", slot, err)
	}
	defer func() { _ = object.Body.Close() }()

	body, err := io.ReadAll(object.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("read the lock of slot %d: %w", slot, err)
	}
	var lock Lock
	if err := json.Unmarshal(body, &lock); err != nil {
		return nil, nil, fmt.Errorf("the lock file of slot %d is broken: %w", slot, err)
	}
	if lock.LabID == "" || lock.ExpiresAt.IsZero() || lock.Slot != slot {
		return nil, nil, fmt.Errorf("the lock file of slot %d is broken: it needs lab_id, expires_at and this slot", slot)
	}
	return &lock, object.ETag, nil
}

func errorCode(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		return api.ErrorCode()
	}
	return ""
}
