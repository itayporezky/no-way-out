package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/sns"

	"github.com/itayporezky/no-way-out/internal/fakeaws"
	"github.com/itayporezky/no-way-out/internal/lock"
	"github.com/itayporezky/no-way-out/internal/sweep"
)

var (
	ctx  = context.Background()
	noon = time.Date(2030, 1, 31, 12, 0, 0, 0, time.UTC)
	old  = &fakeaws.Thing{Type: "volume", ID: "vol-old"}
)

type fakeSNS struct {
	sent []string
	fail error
}

func (f *fakeSNS) Publish(_ context.Context, in *sns.PublishInput, _ ...func(*sns.Options)) (*sns.PublishOutput, error) {
	if f.fail != nil {
		return nil, f.fail
	}
	f.sent = append(f.sent, *in.Message)
	return &sns.PublishOutput{}, nil
}

// setup returns a janitor at noon, in an account with the hub, whose baseline is one old volume.
func setup(things ...*fakeaws.Thing) (janitor, *fakeaws.EC2, *fakeaws.S3, *fakeSNS) {
	cloud := &fakeaws.EC2{Things: slices.Concat(things, fakeaws.Hub(), []*fakeaws.Thing{old})}
	bucket := &fakeaws.S3{Files: map[string]string{sweep.BaselineKey: `[{"type":"volume","id":"vol-old"}]`}}
	mail := &fakeSNS{}
	return janitor{ec2: cloud, s3: bucket, sns: mail, now: func() time.Time { return noon }}, cloud, bucket, mail
}

func takeLock(t *testing.T, bucket *fakeaws.S3, labID string, expires time.Time) {
	t.Helper()
	if _, err := lock.Take(ctx, bucket, "", labID, expires); err != nil {
		t.Fatal(err)
	}
}

// Lab A was deleted early and lab B is running. Then A's old timer goes off.
func TestOldTimerLeavesANewerLabAlone(t *testing.T) {
	j, cloud, bucket, mail := setup(fakeaws.Lab(1, "lab-b")...)
	takeLock(t, bucket, "lab-b", noon.Add(time.Hour))
	before := cloud.IDs()

	for _, mode := range []string{"sweep", "release", "audit"} {
		if _, err := j.run(ctx, job{Mode: mode, LabID: "lab-a"}); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
	}
	if after := cloud.IDs(); !slices.Equal(before, after) {
		t.Errorf("lab B changed from\n%v\nto\n%v", before, after)
	}
	if taken, err := lock.List(ctx, bucket, ""); err != nil || len(taken) != 1 || taken[0].LabID != "lab-b" {
		t.Errorf("lab B lost its slot: %v, %v", taken, err)
	}
	if len(mail.sent) > 0 {
		t.Errorf("alerted: %q", mail.sent)
	}
}

// Step Functions repeats 'sweep' while it fails, so it must fail until all is gone.
func TestSweepFailsUntilNothingIsLeft(t *testing.T) {
	j, cloud, _, _ := setup(fakeaws.Lab(1, "lab-a")...)
	_, err := j.run(ctx, job{Mode: "sweep", LabID: "lab-a"})
	if err == nil || !strings.Contains(err.Error(), "vpc vpc-lab-a") {
		t.Fatalf("the first pass gave %v, want an error that names what is left", err)
	}
	for range 10 {
		if _, err = j.run(ctx, job{Mode: "sweep", LabID: "lab-a"}); err == nil {
			break
		}
	}
	if _, empty, _, _ := setup(); err != nil || !slices.Equal(cloud.IDs(), empty.IDs()) {
		t.Errorf("ended with %v and error %v", cloud.IDs(), err)
	}

	cloud.Fail = map[string]error{"DescribeVpcs": errors.New("no answer")}
	if _, err := j.run(ctx, job{Mode: "sweep", LabID: "lab-a"}); err == nil {
		t.Error("AWS did not answer, but the sweep says the lab is gone")
	}
}

func TestAudit(t *testing.T) {
	stray := &fakeaws.Thing{Type: "security-group", ID: "sg-stray", VPC: "vpc-old"}
	volume := &fakeaws.Thing{Type: "volume", ID: "vol-a", Tags: map[string]string{
		"project": "no-way-out", "layer": "lab", "lab_id": "lab-a"}}

	tagged := func(kind, id, layer string) *fakeaws.Thing {
		return &fakeaws.Thing{Type: kind, ID: id, Tags: map[string]string{"project": "no-way-out", "layer": layer}}
	}

	// The listener's machine and address, and the network card that AWS adds without tags
	listener := func(running time.Duration, stopped bool) []*fakeaws.Thing {
		machine := tagged("instance", "i-listener", "listener")
		machine.VPC, machine.Launched, machine.Stopped = "vpc-listener", time.Now().Add(-running), stopped
		return []*fakeaws.Thing{machine, tagged("vpc", "vpc-listener", "listener"), tagged("elastic-ip", "eipalloc-listener", "listener"),
			{Type: "network-interface", ID: "eni-listener", VPC: "vpc-listener", GoesWith: "i-listener"}}
	}

	for name, test := range map[string]struct {
		things  []*fakeaws.Thing
		prepare func(*fakeaws.EC2, *fakeaws.S3)
		want    []string // one part of each finding, or nothing for no alert
	}{
		"nothing there": {},
		"a running lab": {
			things:  fakeaws.Lab(1, "lab-a"),
			prepare: func(_ *fakeaws.EC2, s *fakeaws.S3) { takeLock(t, s, "lab-a", noon.Add(time.Hour)) },
		},
		"the timer is busy deleting": {
			things:  fakeaws.Lab(1, "lab-a"),
			prepare: func(_ *fakeaws.EC2, s *fakeaws.S3) { takeLock(t, s, "lab-a", noon.Add(-5*time.Minute)) },
		},
		"an expired lab": {
			things:  []*fakeaws.Thing{volume},
			prepare: func(_ *fakeaws.EC2, s *fakeaws.S3) { takeLock(t, s, "lab-a", noon.Add(-time.Hour)) },
			want:    []string{"Lab lab-a still has slot 1", `volume vol-a belongs to lab "lab-a"`},
		},
		"a leftover next to a running lab": {
			things:  append(fakeaws.Lab(1, "lab-b"), volume),
			prepare: func(_ *fakeaws.EC2, s *fakeaws.S3) { takeLock(t, s, "lab-b", noon.Add(time.Hour)) },
			want:    []string{"volume vol-a"},
		},
		"several labs, and one of them expired": {
			things: append(fakeaws.Lab(1, "lab-b"), volume, fakeaws.HubRoute(2, "lab-c"),
				&fakeaws.Thing{Type: "vpc-peering-connection", ID: "pcx-lab-c", VPC: "vpc-lab-c", Tags: map[string]string{
					"project": "no-way-out", "layer": "lab", "lab_id": "lab-c"}}),
			prepare: func(_ *fakeaws.EC2, s *fakeaws.S3) {
				takeLock(t, s, "lab-b", noon.Add(time.Hour))
				takeLock(t, s, "lab-c", noon.Add(2*time.Hour))
				takeLock(t, s, "lab-a", noon.Add(-time.Hour))
			},
			want: []string{"Lab lab-a still has slot 3", `volume vol-a belongs to lab "lab-a"`},
		},
		"a route of a dead lab in the hub": {
			things: []*fakeaws.Thing{fakeaws.HubRoute(4, "lab-gone")},
			want:   []string{"route rtb-hub 10.20.4.0/24 is in the hub, but belongs to no lab"},
		},
		"a gateway and a machine in the hub": {
			things: []*fakeaws.Thing{{Type: "internet-gateway", ID: "igw-1", VPC: "vpc-hub"}, tagged("instance", "i-hub", "hub")},
			want:   []string{"internet-gateway igw-1 is in the hub, but the hub has no such thing", "instance i-hub is in the hub"},
		},
		"an untagged stranger": {
			things: []*fakeaws.Thing{stray},
			want:   []string{"security-group sg-stray has no project tag"},
		},
		"base images": {
			things: []*fakeaws.Thing{tagged("image", "ami-1", "image"), tagged("snapshot", "snap-1", "image")},
		},
		"the listener at work":       {things: listener(11*time.Hour, false)},
		"the listener, switched off": {things: listener(100*time.Hour, true)},
		"the listener, left on": {
			things: listener(13*time.Hour, false),
			want:   []string{"instance i-listener is the listener, running since"},
		},
		"a NAT gateway in the listener's network": {
			things: append(listener(time.Hour, true), &fakeaws.Thing{Type: "natgateway", ID: "nat-1", VPC: "vpc-listener"}),
			want:   []string{"natgateway nat-1 is in the listener's layer or network"},
		},
		"a killed image build": {
			things: []*fakeaws.Thing{tagged("instance", "i-builder", "image"), tagged("vpc", "vpc-builder", "image")},
			want:   []string{"instance i-builder belongs to an image build", "vpc vpc-builder belongs to an image build"},
		},
		"our tag without a known layer": {
			things: []*fakeaws.Thing{
				tagged("instance", "i-other", "other"),
				{Type: "volume", ID: "vol-1", Tags: map[string]string{"project": "no-way-out", "lab_id": "lab-a"}},
			},
			prepare: func(_ *fakeaws.EC2, s *fakeaws.S3) { takeLock(t, s, "lab-a", noon.Add(time.Hour)) },
			want:    []string{`instance i-other has our project tag, but its layer is "other"`, `volume vol-1 has our project tag, but its layer is ""`},
		},
		"no baseline": {
			things:  []*fakeaws.Thing{stray},
			prepare: func(_ *fakeaws.EC2, s *fakeaws.S3) { delete(s.Files, sweep.BaselineKey) },
			want:    []string{"no baseline"},
		},
		"a broken baseline": {
			prepare: func(_ *fakeaws.EC2, s *fakeaws.S3) { s.Files[sweep.BaselineKey] = "{" },
			want:    []string{"could not finish: the baseline is broken"},
		},
		"AWS does not answer": {
			prepare: func(c *fakeaws.EC2, _ *fakeaws.S3) {
				c.Fail = map[string]error{"DescribeVolumes": errors.New("no answer")}
			},
			want: []string{"could not finish: cannot see everything in EC2: no answer"},
		},
		"a new lab takes its lock during the check": {
			things: fakeaws.Lab(1, "lab-b"),
			prepare: func(_ *fakeaws.EC2, s *fakeaws.S3) {
				s.AfterGet = func() { takeLock(t, s, "lab-b", noon.Add(time.Hour)) }
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			j, cloud, bucket, mail := setup(test.things...)
			if test.prepare != nil {
				test.prepare(cloud, bucket)
			}
			before := cloud.IDs()
			if _, err := j.run(ctx, job{Mode: "audit"}); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(before, cloud.IDs()) {
				t.Error("an audit must not delete anything")
			}
			if len(test.want) == 0 {
				if len(mail.sent) > 0 {
					t.Errorf("alerted: %q", mail.sent)
				}
				return
			}
			if len(mail.sent) != 1 {
				t.Fatalf("sent %d alerts, want 1", len(mail.sent))
			}
			for _, part := range test.want {
				if !strings.Contains(mail.sent[0], part) {
					t.Errorf("the alert does not say %q:\n%s", part, mail.sent[0])
				}
			}
			// Two lines of introduction, then one line per finding
			if got := strings.Count(mail.sent[0], "\n") - 1; got != len(test.want) {
				t.Errorf("%d findings, want %d:\n%s", got, len(test.want), mail.sent[0])
			}
		})
	}
}

// A check that takes too long must still send its email before the Lambda is stopped.
func TestSlowCheckSendsAnAlert(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		j, _, _, mail := setup(&fakeaws.Thing{Type: "volume", ID: "vol-stray"})
		j.pause = time.Hour
		started := time.Now()
		if _, err := j.run(ctx, job{Mode: "audit"}); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(started); took >= 180*time.Second {
			t.Errorf("took %s", took)
		}
		if len(mail.sent) != 1 || !strings.Contains(mail.sent[0], "could not finish") || !strings.Contains(mail.sent[0], "vol-stray") {
			t.Errorf("sent %q", mail.sent)
		}
	})
}

// Lambda tries again after an error, so an alert that nobody got must be one.
func TestAlertThatCannotBeSentIsAnError(t *testing.T) {
	j, _, bucket, mail := setup()
	bucket.Files = nil
	mail.fail = errors.New("no such topic")
	if _, err := j.run(ctx, job{Mode: "audit"}); !errors.Is(err, mail.fail) {
		t.Errorf("got %v", err)
	}
}

// 'range audit -save-baseline' writes sweep.ListOthers as JSON. The audit after it
// must have nothing to say about the same account.
func TestSavedBaselineCoversTheAccount(t *testing.T) {
	j, cloud, bucket, mail := setup(
		&fakeaws.Thing{Type: "vpc", ID: "vpc-old"},
		&fakeaws.Thing{Type: "security-group", ID: "sg-old", VPC: "vpc-old"},
	)
	list, err := sweep.ListOthers(ctx, cloud)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	if want := `[{"type":"security-group","id":"sg-old"},{"type":"volume","id":"vol-old"},{"type":"vpc","id":"vpc-old"}]`; string(saved) != want {
		t.Errorf("the baseline is\n%s\nwant\n%s", saved, want)
	}
	bucket.Files[sweep.BaselineKey] = string(saved)
	if _, err := j.run(ctx, job{Mode: "audit"}); err != nil || len(mail.sent) > 0 {
		t.Errorf("error %v, alerts %q", err, mail.sent)
	}
}

func TestUnknownModeIsAnError(t *testing.T) {
	j, _, _, _ := setup()
	if _, err := j.run(ctx, job{}); err == nil {
		t.Error("an empty job was accepted")
	}
}

// The alarm in AWS stays quiet as long as it sees this line. So it must be there after every
// check that worked, and never after one whose alert was lost.
func TestLastLineOfTheCheck(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)

	j, _, bucket, mail := setup()
	if _, err := j.run(ctx, job{Mode: "audit"}); err != nil || !strings.HasSuffix(out.String(), auditFinished+"\n") {
		t.Errorf("nothing found: error %v, log\n%s", err, &out)
	}

	out.Reset()
	bucket.Files = nil // no baseline, which is a finding
	if _, err := j.run(ctx, job{Mode: "audit"}); err != nil || len(mail.sent) != 1 || !strings.HasSuffix(out.String(), auditFinished+"\n") {
		t.Errorf("alert sent: error %v, %d alerts, log\n%s", err, len(mail.sent), &out)
	}

	out.Reset()
	mail.fail = errors.New("no such topic")
	if _, err := j.run(ctx, job{Mode: "audit"}); err == nil || strings.Contains(out.String(), auditFinished) {
		t.Errorf("alert lost: error %v, log\n%s", err, &out)
	}

	out.Reset()
	if _, err := j.run(ctx, job{Mode: "sweep", LabID: "lab-a"}); err != nil || strings.Contains(out.String(), auditFinished) {
		t.Errorf("a sweep is no check: error %v, log\n%s", err, &out)
	}
}

// The program that writes the line and the filter that counts it must use the same words
func TestAlarmKnowsTheLastLine(t *testing.T) {
	code, err := os.ReadFile("../../terraform/control/alarms.tf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(code), `= "\"`+auditFinished+`\""`) {
		t.Errorf("terraform/control/alarms.tf does not look for %q", auditFinished)
	}
}
