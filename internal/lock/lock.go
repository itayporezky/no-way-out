// Package lock makes sure that only one lab exists at a time. The lock is one small
// file in the data bucket that names the lab. S3 checks a condition and writes or
// deletes in one step, so two people can never both get it.
// https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-requests.html
package lock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

// Key is where the lock is in the data bucket.
const Key = "lab/active.json"

// Lock names the lab that may exist now.
type Lock struct {
	LabID     string    `json:"lab_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// S3 is every S3 call this package makes.
type S3 interface {
	GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	DeleteObject(context.Context, *s3.DeleteObjectInput, ...func(*s3.Options)) (*s3.DeleteObjectOutput, error)
}

// HeldError means that another lab has the lock.
type HeldError struct{ Holder Lock }

func (e *HeldError) Error() string {
	return fmt.Sprintf("lab %s has the lock, it expires at %s", e.Holder.LabID, e.Holder.ExpiresAt.Format(time.RFC3339))
}

// Take gets the lock for a lab, or returns a HeldError.
func Take(ctx context.Context, client S3, bucket, labID string, expiresAt time.Time) error {
	if labID == "" {
		return errors.New("no lab ID given")
	}
	// Whole seconds in UTC, so the file has the same time as the timer and the tags
	body, err := json.Marshal(Lock{LabID: labID, ExpiresAt: expiresAt.UTC().Truncate(time.Second)})
	if err != nil {
		return err
	}
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(Key),
		Body:        bytes.NewReader(body),
		ContentType: aws.String("application/json"),
		IfNoneMatch: aws.String("*"), // only if there is no lock yet
	})
	if err == nil {
		return nil
	}
	if errorCode(err) != "PreconditionFailed" {
		return fmt.Errorf("take the lock: %w", err)
	}

	// Our own lock can be in the way: if the answer to a write that worked got lost,
	// the SDK sends the write again.
	holder, err := Read(ctx, client, bucket)
	switch {
	case err != nil:
		return err
	case holder == nil:
		return errors.New("the lock was released just now, try again")
	case holder.LabID != labID:
		return &HeldError{Holder: *holder}
	}
	return nil
}

// Read returns the lock, or nil if no lab has it.
func Read(ctx context.Context, client S3, bucket string) (*Lock, error) {
	lock, _, err := read(ctx, client, bucket)
	return lock, err
}

// Release removes the lock if it still names this lab, and reports whether it did.
// If another lab has the lock, or nobody, that is fine and nothing changes.
func Release(ctx context.Context, client S3, bucket, labID string) (bool, error) {
	lock, etag, err := read(ctx, client, bucket)
	if err != nil {
		return false, err
	}
	if lock == nil || lock.LabID != labID {
		return false, nil
	}
	_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket:  aws.String(bucket),
		Key:     aws.String(Key),
		IfMatch: etag, // only the exact file we just read, never a newer lock
	})
	if err != nil {
		return false, fmt.Errorf("release the lock: %w", err)
	}
	return true, nil
}

func read(ctx context.Context, client S3, bucket string) (*Lock, *string, error) {
	object, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(Key)})
	if errorCode(err) == "NoSuchKey" {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read the lock: %w", err)
	}
	defer func() { _ = object.Body.Close() }()

	body, err := io.ReadAll(object.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("read the lock: %w", err)
	}
	var lock Lock
	if err := json.Unmarshal(body, &lock); err != nil {
		return nil, nil, fmt.Errorf("the lock file is broken: %w", err)
	}
	if lock.LabID == "" || lock.ExpiresAt.IsZero() {
		return nil, nil, errors.New("the lock file is broken: lab_id or expires_at is missing")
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
