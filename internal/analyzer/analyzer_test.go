package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"
)

// fake is AWS with one analysis. Without changes it succeeds at the third look, with no
// findings.
type fake struct {
	fail     map[string]error // by call name
	looks    int              // how often the analysis is still running
	hidden   int              // how often AWS does not know the new analysis yet
	analysis types.NetworkInsightsAccessScopeAnalysis
	ends     []string // where each finding ends. Every answer has one finding per page
	badPage  int      // the page that fails, counted from 1

	question *ec2.CreateNetworkInsightsAccessScopeInput
	tags     [][]types.TagSpecification
}

func newFake() *fake {
	return &fake{looks: 2, fail: map[string]error{}, analysis: types.NetworkInsightsAccessScopeAnalysis{
		Status: types.AnalysisStatusSucceeded, FindingsFound: types.FindingsFoundFalse, AnalyzedEniCount: aws.Int32(5),
	}}
}

// refusal is what AWS answers without a permission. The message names the account.
var refusal = &smithy.GenericAPIError{Code: "UnauthorizedOperation",
	Message: "User: arn:aws:sts::123456789012:assumed-role/range-operator/me is not authorized"}

type opt = func(*ec2.Options)

func (f *fake) CreateNetworkInsightsAccessScope(_ context.Context, in *ec2.CreateNetworkInsightsAccessScopeInput, _ ...opt) (*ec2.CreateNetworkInsightsAccessScopeOutput, error) {
	f.question, f.tags = in, append(f.tags, in.TagSpecifications)
	return &ec2.CreateNetworkInsightsAccessScopeOutput{NetworkInsightsAccessScope: &types.NetworkInsightsAccessScope{
		NetworkInsightsAccessScopeId: aws.String("nis-1"),
	}}, f.fail["create"]
}

func (f *fake) StartNetworkInsightsAccessScopeAnalysis(_ context.Context, in *ec2.StartNetworkInsightsAccessScopeAnalysisInput, _ ...opt) (*ec2.StartNetworkInsightsAccessScopeAnalysisOutput, error) {
	f.tags = append(f.tags, in.TagSpecifications)
	if *in.NetworkInsightsAccessScopeId != "nis-1" {
		return nil, errors.New("wrong scope")
	}
	return &ec2.StartNetworkInsightsAccessScopeAnalysisOutput{NetworkInsightsAccessScopeAnalysis: &types.NetworkInsightsAccessScopeAnalysis{
		NetworkInsightsAccessScopeAnalysisId: aws.String("nisa-1"), Status: types.AnalysisStatusRunning,
	}}, f.fail["start"]
}

func (f *fake) DescribeNetworkInsightsAccessScopeAnalyses(_ context.Context, in *ec2.DescribeNetworkInsightsAccessScopeAnalysesInput, _ ...opt) (*ec2.DescribeNetworkInsightsAccessScopeAnalysesOutput, error) {
	if len(in.NetworkInsightsAccessScopeAnalysisIds) != 1 || in.NetworkInsightsAccessScopeAnalysisIds[0] != "nisa-1" {
		return nil, errors.New("wrong analysis")
	}
	if err := f.fail["look"]; err != nil {
		return nil, err
	}
	if f.hidden > 0 {
		f.hidden--
		return nil, &smithy.GenericAPIError{Code: "InvalidThing.NotFound"}
	}
	now := f.analysis
	if f.looks > 0 {
		f.looks--
		now = types.NetworkInsightsAccessScopeAnalysis{Status: types.AnalysisStatusRunning}
	}
	return &ec2.DescribeNetworkInsightsAccessScopeAnalysesOutput{
		NetworkInsightsAccessScopeAnalyses: []types.NetworkInsightsAccessScopeAnalysis{now},
	}, nil
}

func (f *fake) GetNetworkInsightsAccessScopeAnalysisFindings(_ context.Context, in *ec2.GetNetworkInsightsAccessScopeAnalysisFindingsInput, _ ...opt) (*ec2.GetNetworkInsightsAccessScopeAnalysisFindingsOutput, error) {
	n, _ := strconv.Atoi(aws.ToString(in.NextToken))
	if n+1 == f.badPage {
		return nil, refusal
	}
	out := &ec2.GetNetworkInsightsAccessScopeAnalysisFindingsOutput{}
	if n < len(f.ends) {
		arn := func(kind string) *types.AnalysisComponent {
			return &types.AnalysisComponent{Arn: aws.String("arn:aws:ec2:us-east-1:123456789012:" + kind + "/x-1")}
		}
		out.AnalysisFindings = []types.AccessScopeAnalysisFinding{{FindingComponents: []types.PathComponent{
			{Component: arn("network-interface")}, {Component: arn(f.ends[n])},
		}}}
	}
	if n+1 < len(f.ends) {
		out.NextToken = aws.String(strconv.Itoa(n + 1))
	}
	return out, nil
}

func TestAsk(t *testing.T) {
	const gateway, peering = "internet-gateway", "vpc-peering-connection"
	found := func(f *fake, ends ...string) {
		f.analysis.FindingsFound, f.ends = types.FindingsFoundTrue, ends
	}
	for name, test := range map[string]struct {
		change func(*fake)
		status Status
		detail string // a part of it
	}{
		"no path":                      {func(*fake) {}, NoPathFound, "(5 network interfaces analysed)"},
		"a path":                       {func(f *fake) { found(f, gateway) }, PathFound, "1 paths, to: internet-gateway (5"},
		"several pages of paths":       {func(f *fake) { found(f, peering, gateway, gateway) }, PathFound, "3 paths, to: internet-gateway, vpc-peering-connection"},
		"the second page fails":        {func(f *fake) { found(f, gateway, peering); f.badPage = 2 }, PathFound, "at least 1 paths, to: internet-gateway"},
		"paths, but none can be read":  {func(f *fake) { found(f, gateway); f.badPage = 1 }, PathFound, "did not list them"},
		"AWS shows the analysis late":  {func(f *fake) { f.hidden = 3 }, NoPathFound, ""},
		"no answer about the findings": {func(f *fake) { f.badPage = 1 }, NotRun, "cannot read the findings: UnauthorizedOperation"},
		// Half an answer without a path must not look like a clean one
		"a warning": {func(f *fake) {
			f.analysis.WarningMessage = aws.String("skipped vpc-0123 of 123456789012")
		}, NotRun, "may be incomplete: skipped ... of ..."},
		"AWS does not know": {func(f *fake) { f.analysis.FindingsFound = types.FindingsFoundUnknown }, NotRun, "does not know"},
		"the analysis fails": {func(f *fake) {
			f.analysis = types.NetworkInsightsAccessScopeAnalysis{Status: types.AnalysisStatusFailed,
				StatusMessage: aws.String("The request failed due to inaccessible resource [arn:aws:ec2:us-east-1:123456789012:vpc/vpc-1]")}
		}, NotRun, "failed due to inaccessible resource ..."},
		"it fails without a reason": {func(f *fake) { f.analysis.Status = types.AnalysisStatusFailed }, NotRun, "gave no reason"},
		"too slow":                  {func(f *fake) { f.looks = 1000 }, NotRun, "did not finish: it took too long"},
		"no right to create":        {func(f *fake) { f.fail["create"] = refusal }, NotRun, "cannot create the access scope: UnauthorizedOperation"},
		"no right to start":         {func(f *fake) { f.fail["start"] = refusal }, NotRun, "cannot start the analysis: UnauthorizedOperation"},
		"no right to look":          {func(f *fake) { f.fail["look"] = refusal }, NotRun, "did not finish: UnauthorizedOperation"},
		"no connection":             {func(f *fake) { f.fail["create"] = errors.New("dial tcp 192.0.2.1:443") }, NotRun, "no answer"},
	} {
		t.Run(name, func(t *testing.T) {
			// A fake clock, so waiting takes no real time
			synctest.Test(t, func(t *testing.T) {
				f, started := newFake(), time.Now()
				test.change(f)
				got := Ask(t.Context(), f, "lab-a", "vpc-1")
				if got.Status != test.status || !strings.Contains(got.Detail, test.detail) {
					t.Errorf("got %+v, want %q with %q", got, test.status, test.detail)
				}
				if took := time.Since(started); took > Limit {
					t.Errorf("took %s", took)
				}
				// The report may be published
				for _, secret := range []string{"123456789012", "vpc-1", "nis-1", "nisa-1", "192.0.2.1"} {
					if strings.Contains(got.Detail, secret) {
						t.Errorf("%q names %s", got.Detail, secret)
					}
				}
			})
		})
	}
}

func TestStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		if got := Ask(ctx, newFake(), "lab-a", "vpc-1"); got.Status != NotRun {
			t.Errorf("got %+v", got)
		}
	})
}

// Without the lab's tags on both, nobody would delete them, and our role may not make them.
func TestQuestionAndTags(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFake()
		Ask(t.Context(), f, "lab-a", "vpc-1")

		if len(f.question.MatchPaths) != 1 || len(f.question.ExcludePaths) != 0 {
			t.Fatalf("asked %+v", f.question)
		}
		path := f.question.MatchPaths[0]
		if from := path.Source.ResourceStatement; !reflect.DeepEqual(from.Resources, []string{"vpc-1"}) || from.ResourceTypes != nil {
			t.Errorf("paths start at %+v", from)
		}
		if to := path.Destination.ResourceStatement; !reflect.DeepEqual(to.ResourceTypes, waysOut) || to.Resources != nil {
			t.Errorf("paths end at %+v", to)
		}

		var got []string
		for _, call := range f.tags {
			for _, spec := range call {
				for _, tag := range spec.Tags {
					got = append(got, string(spec.ResourceType)+" "+*tag.Key+"="+*tag.Value)
				}
			}
		}
		want := []string{
			"network-insights-access-scope project=no-way-out",
			"network-insights-access-scope layer=lab",
			"network-insights-access-scope lab_id=lab-a",
			"network-insights-access-scope-analysis project=no-way-out",
			"network-insights-access-scope-analysis layer=lab",
			"network-insights-access-scope-analysis lab_id=lab-a",
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("tags are\n%v\nwant\n%v", got, want)
		}
	})
}

// Part of the contract with whatever reads runs/LAB_ID/report.json
func TestJSON(t *testing.T) {
	got, err := json.Marshal(Result{NoPathFound, "why"})
	if err != nil || string(got) != `{"status":"no path found","detail":"why"}` {
		t.Errorf("got %s, %v", got, err)
	}
}

// A call that the role does not allow would only show up in a real lab.
func TestRoleAllowsEveryCall(t *testing.T) {
	policy, err := os.ReadFile("../../terraform/bootstrap/analyzer_policy.tf")
	if err != nil {
		t.Fatal(err)
	}
	api := reflect.TypeFor[EC2]()
	for i := range api.NumMethod() {
		call := api.Method(i).Name
		// ec2:Describe* is allowed in operator_policy.tf
		if !strings.HasPrefix(call, "Describe") && !strings.Contains(string(policy), `"ec2:`+call+`"`) {
			t.Errorf("terraform/bootstrap/analyzer_policy.tf does not allow ec2:%s", call)
		}
	}
}
