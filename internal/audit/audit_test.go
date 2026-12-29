package audit

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/itayporezky/no-way-out/internal/sweep"
)

func TestUnexpected(t *testing.T) {
	old := sweep.Resource{Type: "vpc", ID: "vpc-old"}
	untagged := sweep.Resource{Type: "dhcp-options", ID: "dopt-untagged"}
	labVPC := sweep.Resource{Type: "vpc", ID: "vpc-lab", LabID: "a", Layer: "lab"}
	image := sweep.Resource{Type: "image", ID: "ami-1", Layer: "image"}
	snapshot := sweep.Resource{Type: "snapshot", ID: "snap-1", Layer: "image"}
	builder := sweep.Resource{Type: "instance", ID: "i-builder", Layer: "image"}
	noLayer := sweep.Resource{Type: "volume", ID: "vol-1", LabID: "a"}
	listener := sweep.Resource{Type: "instance", ID: "i-listener", Layer: "listener", RunningSince: time.Now().Add(-11 * time.Hour)}
	address := sweep.Resource{Type: "elastic-ip", ID: "eipalloc-listener", Layer: "listener"}
	forgotten := listener
	forgotten.RunningSince = time.Now().Add(-13 * time.Hour)
	nat := sweep.Resource{Type: "natgateway", ID: "nat-listener", Layer: "listener"}
	hub := sweep.Resource{Type: "vpc", ID: "vpc-hub", Layer: "hub"}
	labRoute := sweep.Resource{Type: "route", ID: "rtb-hub 10.20.1.0/24", LabID: "a", Layer: "lab"}
	deadRoute := sweep.Resource{Type: "route", ID: "rtb-hub 10.20.2.0/24", Layer: "hub"}
	gateway := sweep.Resource{Type: "internet-gateway", ID: "igw-hub", Layer: "hub"}
	noLabID := sweep.Resource{Type: "subnet", ID: "subnet-1", Layer: "lab"}

	tests := []struct {
		name         string
		ours, others []sweep.Resource
		activeLabs   []string
		want         []sweep.Resource
	}{
		{"older things and base images are normal", []sweep.Resource{image, snapshot}, []sweep.Resource{old}, nil, nil},
		{"an untagged leftover", nil, []sweep.Resource{old, untagged}, nil, []sweep.Resource{untagged}},
		{"the active lab is normal", []sweep.Resource{labVPC}, nil, []string{"a"}, nil},
		{"the same lab after its time", []sweep.Resource{labVPC}, nil, nil, []sweep.Resource{labVPC}},
		{"an older lab next to the active one", []sweep.Resource{labVPC}, nil, []string{"b"}, []sweep.Resource{labVPC}},
		{"several active labs", []sweep.Resource{labVPC, labRoute, hub}, nil, []string{"b", "a"}, nil},
		{"the hub without a lab", []sweep.Resource{hub}, nil, nil, nil},
		{"a route of a lab that is gone", []sweep.Resource{hub, labRoute, deadRoute}, nil, []string{"b"}, []sweep.Resource{labRoute, deadRoute}},
		{"a gateway in the hub", []sweep.Resource{hub, gateway}, nil, []string{"a"}, []sweep.Resource{gateway}},
		{"a lab thing without a lab ID, and no lab", []sweep.Resource{noLabID}, nil, nil, []sweep.Resource{noLabID}},
		{"our tags without a layer", []sweep.Resource{labVPC, noLayer}, nil, []string{"a"}, []sweep.Resource{noLayer}},
		{"the listener", []sweep.Resource{listener, address}, nil, nil, nil},
		{"a listener that was left on", []sweep.Resource{forgotten, address}, nil, []string{"a"}, []sweep.Resource{forgotten}},
		{"a NAT gateway in the listener's network", []sweep.Resource{listener, nat}, nil, nil, []sweep.Resource{nat}},
		{"a forgotten image build", []sweep.Resource{image, builder}, nil, []string{"a"}, []sweep.Resource{builder}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := Unexpected(test.ours, test.others, []sweep.Resource{old}, test.activeLabs)
			if !slices.Equal(got, test.want) {
				t.Errorf("got %v, want %v", got, test.want)
			}
		})
	}
}

// fakeS3 stores one object and knows If-None-Match, like the real one.
func fakeS3(t *testing.T) *s3.Client {
	var saved []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && saved != nil && r.Header.Get("If-None-Match") == "*":
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = io.WriteString(w, `<Error><Code>PreconditionFailed</Code></Error>`)
		case r.Method == http.MethodPut:
			saved, _ = io.ReadAll(r.Body)
		case saved == nil:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
		default:
			_, _ = w.Write(saved)
		}
	}))
	t.Cleanup(server.Close)
	return s3.New(s3.Options{
		Region: "us-east-1", BaseEndpoint: &server.URL, UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "fake", SecretAccessKey: "fake"}, nil
		}),
	})
}

func TestBaseline(t *testing.T) {
	client := fakeS3(t)
	if _, err := LoadBaseline(t.Context(), client, "data"); err == nil || !strings.Contains(err.Error(), "no baseline yet") {
		t.Errorf("without a baseline: %v", err)
	}
	want := []sweep.Resource{{Type: "vpc", ID: "vpc-old"}}
	if err := SaveBaseline(t.Context(), client, "data", want); err != nil {
		t.Fatal(err)
	}
	if err := SaveBaseline(t.Context(), client, "data", nil); err == nil || !strings.Contains(err.Error(), "exists already") {
		t.Errorf("a second save: %v", err)
	}
	got, err := LoadBaseline(t.Context(), client, "data")
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
}
