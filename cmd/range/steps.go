package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sfn"
	"github.com/aws/aws-sdk-go-v2/service/sfn/types"

	"github.com/itayporezky/no-way-out/internal/lifecycle"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sweep"
)

// The state machine that deletes labs, made by terraform/control
const timerName = "no-way-out-delete"

const maxClockError = time.Minute

// steps does the steps of package lifecycle for real. Init and Apply come from Tofu.
type steps struct {
	*session
	*lifecycle.Tofu
}

func (s steps) StartTimer(ctx context.Context, lab lifecycle.Lab) error {
	input, err := json.Marshal(map[string]string{
		"lab_id": lab.ID, "expires_at": lab.ExpiresAt.Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	started, err := s.sfn.StartExecution(ctx, &sfn.StartExecutionInput{
		StateMachineArn: aws.String(fmt.Sprintf("arn:aws:states:%s:%s:stateMachine:%s", region, s.account, timerName)),
		Name:            &lab.ID, // so that StopTimer can find it by the lab's name
		Input:           aws.String(string(input)),
	})
	if err != nil {
		return err
	}
	// The timer goes by AWS's clock and we go by ours. If ours is slow, the timer could
	// find nothing and end before the lab is built.
	if off := time.Since(aws.ToTime(started.StartDate)).Abs(); off > maxClockError {
		return fmt.Errorf("the clock of this computer is wrong by %s, set it first", off.Round(time.Second))
	}
	return s.timerRuns(ctx, started.ExecutionArn)
}

// timerRuns looks at the timer itself. A state machine that cannot use its input
// accepts the start and then fails at once, without an alert.
func (s steps) timerRuns(ctx context.Context, arn *string) error {
	for try := 1; ; try++ {
		timer, err := s.sfn.DescribeExecution(ctx, &sfn.DescribeExecutionInput{ExecutionArn: arn})
		var unknown *types.ExecutionDoesNotExist
		if errors.As(err, &unknown) && try < 5 {
			time.Sleep(time.Second) // AWS may need a moment to show a new one
			continue
		}
		if err != nil {
			return fmt.Errorf("see if it runs: %w", err)
		}
		if timer.Status != types.ExecutionStatusRunning {
			return fmt.Errorf("it started, but is now %s", timer.Status)
		}
		return nil
	}
}

func (s steps) StopTimer(ctx context.Context, labID string) error {
	_, err := s.sfn.StopExecution(ctx, &sfn.StopExecutionInput{
		ExecutionArn: aws.String(fmt.Sprintf("arn:aws:states:%s:%s:execution:%s:%s", region, s.account, timerName, labID)),
	})
	var gone *types.ExecutionDoesNotExist
	if errors.As(err, &gone) {
		return nil
	}
	return err
}

func (s steps) TakeLock(ctx context.Context, lab lifecycle.Lab) (int, error) {
	return lock.Take(ctx, s.s3, s.buckets.Data, lab.ID, lab.ExpiresAt)
}

func (s steps) ReleaseLock(ctx context.Context, labID string) error {
	_, err := lock.Release(ctx, s.s3, s.buckets.Data, labID)
	return err
}

func (s steps) ClearSlot(ctx context.Context, slot int) error {
	return sweep.ClearRoute(ctx, s.ec2, lock.Addresses(slot))
}

func (s steps) Destroy(ctx context.Context, lab lifecycle.Lab) error {
	if _, err := s.s3.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: &s.buckets.State, Key: aws.String(lifecycle.StateKey(lab.ID)),
	}); err != nil {
		return fmt.Errorf("find the state file: %w", err)
	}
	// Again even after a create, because this computer may not have built the lab
	if err := s.Init(lifecycle.TofuLimit(lab)); err != nil {
		return err
	}
	return s.Tofu.Destroy(lab, lifecycle.TofuLimit(lab))
}

func (s steps) Sweep(ctx context.Context, labID string) ([]sweep.Resource, error) {
	return sweep.Delete(ctx, s.ec2, labID)
}

// clock shows a time the way the log lines do, in local time
func clock(t time.Time) string { return t.Local().Format("15:04:05") }
