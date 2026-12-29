// Package audit finds things in EC2 that nobody expects, with or without tags.
//
// Deleting goes by tags, so it cannot see a thing that has none. The audit compares
// everything in the region with a baseline: a list that was saved once, while no
// lab existed.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/itayporezky/no-way-out/internal/sweep"
)

// Unexpected returns what neither the baseline nor the active lab explains. ours
// carries our tags or is in one of our networks, others is everything else.
// activeLab is empty if no lab should exist now.
func Unexpected(ours, others, baseline []sweep.Resource, activeLab string) []sweep.Resource {
	var unexpected []sweep.Resource
	for _, resource := range ours {
		// Without the layer tag, the timer would not delete it
		inActiveLab := activeLab != "" && resource.LabID == activeLab && resource.Layer == "lab"
		// The listener stays between labs, but its machine should mostly be off
		listener := resource.Layer == "listener" && !resource.ListenerLeftOn()
		if !inActiveLab && !baseImage(resource) && !listener {
			unexpected = append(unexpected, resource)
		}
	}

	known := map[string]bool{}
	for _, resource := range baseline {
		known[resource.ID] = true
	}
	for _, resource := range others {
		if !known[resource.ID] {
			unexpected = append(unexpected, resource)
		}
	}
	return unexpected
}

// baseImage is true for the images that labs start from, which stay between labs. A
// machine or network left by an image build is not one of them.
func baseImage(resource sweep.Resource) bool {
	return resource.Layer == "image" && (resource.Type == "image" || resource.Type == "snapshot")
}

// SaveBaseline records what the account holds now. IfNoneMatch makes S3 itself
// refuse to replace an older baseline.
func SaveBaseline(ctx context.Context, client *s3.Client, bucket string, others []sweep.Resource) error {
	data, err := json.MarshalIndent(others, "", "  ")
	if err != nil {
		return err
	}
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &bucket, Key: aws.String(sweep.BaselineKey), Body: bytes.NewReader(data), IfNoneMatch: aws.String("*"),
	})
	var refused smithy.APIError
	if errors.As(err, &refused) && refused.ErrorCode() == "PreconditionFailed" {
		return fmt.Errorf("a baseline exists already: %s in the data bucket. Look at it and delete it first", sweep.BaselineKey)
	}
	return err
}

// LoadBaseline reads what SaveBaseline saved.
func LoadBaseline(ctx context.Context, client *s3.Client, bucket string) ([]sweep.Resource, error) {
	object, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: aws.String(sweep.BaselineKey)})
	var missing *types.NoSuchKey
	if errors.As(err, &missing) {
		return nil, errors.New("no baseline yet: run 'range audit -save-baseline' once, while no lab exists")
	}
	if err != nil {
		return nil, fmt.Errorf("read the baseline: %w", err)
	}
	defer func() { _ = object.Body.Close() }()

	var baseline []sweep.Resource
	if err := json.NewDecoder(object.Body).Decode(&baseline); err != nil {
		return nil, fmt.Errorf("read the baseline: %w", err)
	}
	return baseline, nil
}
