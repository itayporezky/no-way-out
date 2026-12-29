// Package fakeaws has small in-memory stand-ins for AWS. Only tests use it.
package fakeaws

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// S3 holds files by key and follows the conditions on writes and deletes. Many labs may
// use it at the same time: each call is one step, as in the real one.
type S3 struct {
	mu    sync.Mutex
	Files map[string]string
	Fail  map[string]error // by call name, such as "GetObject"
	// AfterGet runs once after the next read, to act as somebody else in between
	AfterGet func()
	// DeletedMeanwhile makes the next write fail with this code, and then the file is gone:
	// somebody else deleted it at that moment
	DeletedMeanwhile string
}

func code(name string) error { return &smithy.GenericAPIError{Code: name, Message: "fake"} }

// The real tag is a checksum too: another content, another tag
func etag(content string) *string { return aws.String(fmt.Sprintf("%q", content)) }

func (f *S3) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	content, ok := f.Files[*in.Key]
	then, err := f.AfterGet, f.Fail["GetObject"]
	f.AfterGet = nil
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if then != nil {
		then() // may call us again
	}
	if !ok {
		return nil, &types.NoSuchKey{}
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewBufferString(content)), ETag: etag(content)}, nil
}

func (f *S3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.Fail["PutObject"]; err != nil {
		return nil, err
	}
	if refused := f.DeletedMeanwhile; refused != "" {
		f.DeletedMeanwhile = ""
		delete(f.Files, *in.Key)
		return nil, code(refused)
	}
	if _, exists := f.Files[*in.Key]; exists && aws.ToString(in.IfNoneMatch) == "*" {
		return nil, code("PreconditionFailed")
	}
	content, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	if f.Files == nil {
		f.Files = map[string]string{}
	}
	f.Files[*in.Key] = string(content)
	return &s3.PutObjectOutput{}, nil
}

func (f *S3) DeleteObject(_ context.Context, in *s3.DeleteObjectInput, _ ...func(*s3.Options)) (*s3.DeleteObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.Fail["DeleteObject"]; err != nil {
		return nil, err
	}
	if in.IfMatch != nil && *in.IfMatch != *etag(f.Files[*in.Key]) {
		return nil, code("PreconditionFailed")
	}
	delete(f.Files, *in.Key)
	return &s3.DeleteObjectOutput{}, nil
}
