// Command janitor is the Lambda behind the delete timer. It works inside AWS, so it
// also runs when the laptop that built a lab is off. docs/deletion.md explains it.
//
// Its input names one job:
//
//	{"mode": "sweep", "lab_id": "..."}    one pass of deleting a lab
//	{"mode": "release", "lab_id": "..."}  free the lab's slot for the next one
//	{"mode": "audit"}                     look for leftovers, delete nothing
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"

	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sweep"
)

// grace is how long after its end a lab may still be there. The timer needs some
// minutes to delete it, and that is no reason to alert.
const grace = 15 * time.Minute

// lookFor ends a check that AWS keeps waiting. The Lambda itself ends after 180 seconds
// (terraform/control/janitor.tf), and then nobody would send the email.
const lookFor = 150 * time.Second

// auditFinished is the last line of a check that worked. AWS counts these lines, and
// sends an email if there are none for hours (terraform/control/alarms.tf).
const auditFinished = "audit finished"

type job struct {
	Mode  string `json:"mode"`
	LabID string `json:"lab_id"`
}

type janitor struct {
	ec2 sweep.API
	s3  lock.S3
	sns interface {
		Publish(context.Context, *sns.PublishInput, ...func(*sns.Options)) (*sns.PublishOutput, error)
	}
	bucket string // the data bucket
	topic  string // where alerts go
	now    func() time.Time
	pause  time.Duration // between the two looks of an audit
}

func main() {
	cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRetryer(sweep.Patient))
	if err != nil {
		log.Fatal(err)
	}
	j := janitor{
		ec2:    ec2.NewFromConfig(cfg),
		s3:     s3.NewFromConfig(cfg),
		sns:    sns.NewFromConfig(cfg),
		bucket: os.Getenv("DATA_BUCKET"),
		topic:  os.Getenv("ALERT_TOPIC"),
		now:    time.Now,
		pause:  time.Minute,
	}
	lambda.Start(j.run)
}

func (j janitor) run(ctx context.Context, in job) (any, error) {
	switch in.Mode {
	case "sweep":
		return j.sweep(ctx, in.LabID)
	case "release":
		released, err := lock.Release(ctx, j.s3, j.bucket, in.LabID)
		log.Printf("lab %s: slot freed: %t, error: %v", in.LabID, released, err)
		return map[string]bool{"released": released}, err
	case "audit":
		return j.audit(ctx)
	}
	return nil, fmt.Errorf("unknown mode %q", in.Mode)
}

// sweep makes one pass over one lab. Anything left is an error, because Step
// Functions repeats a step that fails. So "not empty yet" and "AWS did not answer"
// are both tried again, and neither can pass for success.
func (j janitor) sweep(ctx context.Context, labID string) (any, error) {
	left, err := sweep.Delete(ctx, j.ec2, labID)
	if len(left) > 0 {
		err = errors.Join(fmt.Errorf("%d left of lab %s: %s", len(left), labID, join(left)), err)
	}
	if err != nil {
		log.Print(err)
		return nil, err
	}
	log.Printf("lab %s: nothing left", labID)
	return map[string]int{"left": 0}, nil
}

// audit sends an alert about anything that should not be there.
func (j janitor) audit(ctx context.Context) (any, error) {
	limited, cancel := context.WithTimeout(ctx, lookFor)
	defer cancel()
	findings, err := j.lookTwice(limited)
	if err != nil {
		// Silence would look like "all is well"
		findings = append(findings, "The check could not finish: "+err.Error())
	}
	log.Printf("%d findings: %q", len(findings), findings)
	if len(findings) > 0 {
		_, err := j.sns.Publish(ctx, &sns.PublishInput{
			TopicArn: aws.String(j.topic),
			Subject:  aws.String("no-way-out: the hourly check found something"),
			Message: aws.String("Nothing was deleted. docs/deletion.md says what to do.\n\n" +
				strings.Join(findings, "\n")),
		})
		if err != nil {
			return nil, fmt.Errorf("send the alert: %w", err)
		}
	}
	log.Print(auditFinished)
	return map[string][]string{"findings": findings}, nil
}

// lookTwice returns what is wrong now and still wrong after a pause. A single look
// can fall between two steps of a lab that is just being built or deleted.
func (j janitor) lookTwice(ctx context.Context) ([]string, error) {
	first, err := j.look(ctx)
	if err != nil || len(first) == 0 {
		return nil, err
	}
	select {
	case <-time.After(j.pause):
	case <-ctx.Done():
		return first, ctx.Err()
	}
	second, err := j.look(ctx)
	if err != nil {
		return first, err
	}
	return slices.DeleteFunc(first, func(finding string) bool { return !slices.Contains(second, finding) }), nil
}

func (j janitor) look(ctx context.Context) ([]string, error) {
	var findings []string

	taken, err := lock.List(ctx, j.s3, j.bucket)
	if err != nil {
		return nil, err
	}
	active := map[string]bool{}
	for _, holder := range taken {
		if j.now().After(holder.ExpiresAt.Add(grace)) {
			findings = append(findings, fmt.Sprintf("Lab %s still has slot %d, but expired at %s. No new lab can use this slot.",
				holder.LabID, holder.Slot, holder.ExpiresAt.Format(time.RFC3339)))
		} else {
			active[holder.LabID] = true
		}
	}

	ours, err := sweep.ListProject(ctx, j.ec2)
	if err != nil {
		return nil, err
	}
	for _, r := range ours {
		switch {
		case r.Layer == "lab" && active[r.LabID]:
		case r.Layer == "lab":
			findings = append(findings, fmt.Sprintf("%s belongs to lab %q, which should be gone.", r, r.LabID))
		case r.ExpectedHub(): // always stays
		case r.Type == "route":
			findings = append(findings, fmt.Sprintf("%s is in the hub, but belongs to no lab. It can block the next lab with these addresses.", r))
		case r.Layer == "hub":
			findings = append(findings, fmt.Sprintf("%s is in the hub, but the hub has no such thing.", r))
		case r.Layer == "image" && (r.Type == "image" || r.Type == "snapshot"): // these stay between labs
		case r.Layer == "image":
			findings = append(findings, fmt.Sprintf("%s belongs to an image build. That is fine only if one is running now.", r))
		case r.ListenerLeftOn():
			findings = append(findings, fmt.Sprintf("%s is the listener, running since %s. Switch it off: just listener-off",
				r, r.RunningSince.Format(time.RFC3339)))
		case r.ExpectedListener(): // stays between labs
		case r.Layer == "listener":
			findings = append(findings, fmt.Sprintf("%s is in the listener's layer or network, but the listener has no such thing.", r))
		default:
			findings = append(findings, fmt.Sprintf("%s has our project tag, but its layer is %q.", r, r.Layer))
		}
	}

	known, err := j.baseline(ctx)
	if err != nil {
		return nil, err
	}
	if known == nil {
		return append(findings, "There is no baseline, so untagged things were NOT checked."), nil
	}
	others, err := sweep.ListOthers(ctx, j.ec2)
	if err != nil {
		return nil, err
	}
	for _, r := range others {
		if !known[r.String()] {
			findings = append(findings, fmt.Sprintf("%s has no project tag and is not in the baseline.", r))
		}
	}
	return findings, nil
}

// baseline reads what was in the account before this project. Nil means that nobody
// has recorded it yet.
func (j janitor) baseline(ctx context.Context) (map[string]bool, error) {
	object, err := j.s3.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(j.bucket), Key: aws.String(sweep.BaselineKey),
	})
	var missing *types.NoSuchKey
	if errors.As(err, &missing) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the baseline: %w", err)
	}
	defer func() { _ = object.Body.Close() }()

	body, err := io.ReadAll(object.Body)
	if err != nil {
		return nil, fmt.Errorf("read the baseline: %w", err)
	}
	var list []sweep.Resource
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("the baseline is broken: %w", err)
	}
	known := map[string]bool{}
	for _, r := range list {
		known[r.String()] = true
	}
	return known, nil
}

func join(list []sweep.Resource) string {
	var names []string
	for _, r := range list {
		names = append(names, r.String())
	}
	return strings.Join(names, ", ")
}
