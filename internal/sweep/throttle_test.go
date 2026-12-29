package sweep

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

// busyEC2 refuses the first tries of every call, then says that nothing exists.
type busyEC2 struct {
	refuse int

	mu    sync.Mutex
	tries map[string]int
}

func (b *busyEC2) Do(r *http.Request) (*http.Response, error) {
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	// The SDK sends the same ID with every try of one call
	call := r.Header.Get("Amz-Sdk-Invocation-Id")
	b.mu.Lock()
	b.tries[call]++
	try := b.tries[call]
	b.mu.Unlock()

	status, answer := http.StatusOK, fmt.Sprintf("<%[1]sResponse></%[1]sResponse>", r.PostForm.Get("Action"))
	if try <= b.refuse {
		status = http.StatusServiceUnavailable
		answer = "<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>slow down</Message></Error></Errors></Response>"
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(answer))}, nil
}

// Nine sweeps at once, while AWS refuses the first five tries of every call. The SDK's own
// way to repeat would not get through.
func TestThrottlingIsRetried(t *testing.T) {
	failures := func(t *testing.T, retryer aws.Retryer) int {
		client := ec2.New(ec2.Options{
			Region: "us-east-1", HTTPClient: &busyEC2{refuse: 5, tries: map[string]int{}}, Retryer: retryer,
			Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "fake", SecretAccessKey: "fake"}, nil
			}),
		})
		var failed atomic.Int32
		var all sync.WaitGroup
		for slot := range 9 {
			all.Go(func() {
				if _, err := Delete(t.Context(), client, fmt.Sprintf("lab-%d", slot)); err != nil {
					failed.Add(1)
				}
			})
		}
		all.Wait()
		return int(failed.Load())
	}
	synctest.Test(t, func(t *testing.T) { // the waiting takes no real time
		if failed := failures(t, Patient()); failed > 0 {
			t.Errorf("%d of 9 sweeps failed", failed)
		}
		more := retry.NewStandard(func(o *retry.StandardOptions) { o.MaxAttempts = 10 })
		if failed := failures(t, more); failed == 0 {
			t.Error("none failed with the SDK's shared budget, so Patient can be simpler")
		}
	})
}
