// Package fakeaws has small in-memory stand-ins for AWS. Only tests use it.
package fakeaws

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// S3 holds files by key and follows the conditions on writes and deletes.
type S3 struct {
	Files map[string]string
	Fail  map[string]error // by call name, such as "GetObject"
	// AfterGet runs once after the next read, to act as somebody else in between
	AfterGet func()
}

func code(name string) error { return &smithy.GenericAPIError{Code: name, Message: "fake"} }

// The real tag is a checksum too: another content, another tag
func etag(content string) *string { return aws.String(fmt.Sprintf("%q", content)) }

func (f *S3) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	if err := f.Fail["GetObject"]; err != nil {
		return nil, err
	}
	content, ok := f.Files[*in.Key]
	if then := f.AfterGet; then != nil {
		f.AfterGet = nil
		then()
	}
	if !ok {
		return nil, &types.NoSuchKey{}
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewBufferString(content)), ETag: etag(content)}, nil
}

func (f *S3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if err := f.Fail["PutObject"]; err != nil {
		return nil, err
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
	if err := f.Fail["DeleteObject"]; err != nil {
		return nil, err
	}
	if in.IfMatch != nil && *in.IfMatch != *etag(f.Files[*in.Key]) {
		return nil, code("PreconditionFailed")
	}
	delete(f.Files, *in.Key)
	return &s3.DeleteObjectOutput{}, nil
}
