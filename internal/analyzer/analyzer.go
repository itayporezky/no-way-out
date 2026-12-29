// Package analyzer asks AWS for a second opinion about a lab: does Network Access
// Analyzer, a service of AWS, know a path out of it?
//
// The answer is only there to be compared with our own tests. It never changes the
// verdict, so nothing in here is an error: what goes wrong ends as NotRun, with the reason.
// docs/analyzer.md says what it costs and what it cannot see.
package analyzer

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"
)

const (
	// Limit is the longest that we wait. AWS says that an analysis takes "a few minutes".
	Limit = 5 * time.Minute

	pause = 5 * time.Second // between two looks at a running analysis
)

// Status is the answer in a few words.
type Status string

const (
	PathFound   Status = "path found"
	NoPathFound Status = "no path found"
	NotRun      Status = "not run" // or not finished, so there is no answer
)

// Result is what the report keeps. GitHub's log shows it, so there are no IDs in it.
type Result struct {
	Status Status `json:"status"`
	Detail string `json:"detail"`
}

// EC2 is every call that this package makes. The role in terraform/bootstrap must allow
// all of them, and a test compares the two.
type EC2 interface {
	ec2.DescribeNetworkInsightsAccessScopeAnalysesAPIClient
	ec2.GetNetworkInsightsAccessScopeAnalysisFindingsAPIClient
	CreateNetworkInsightsAccessScope(context.Context, *ec2.CreateNetworkInsightsAccessScopeInput, ...func(*ec2.Options)) (*ec2.CreateNetworkInsightsAccessScopeOutput, error)
	StartNetworkInsightsAccessScopeAnalysis(context.Context, *ec2.StartNetworkInsightsAccessScopeAnalysisInput, ...func(*ec2.Options)) (*ec2.StartNetworkInsightsAccessScopeAnalysisOutput, error)
}

// waysOut is where a path out of a lab can end. AWS's own ready-made question about
// outbound paths, AWS-VPC-Egress, names the same five:
// https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/getting-started.html
// A path through a NAT gateway ends at an internet gateway, so it needs no line here.
var waysOut = []string{
	"AWS::EC2::InternetGateway",
	"AWS::EC2::TransitGatewayAttachment",
	"AWS::EC2::VPCEndpoint",
	"AWS::EC2::VPCPeeringConnection",
	"AWS::EC2::VPNGateway",
}

// Ask looks for paths out of one lab's network. It leaves two things in AWS, the question
// (an "access scope") and the analysis. They carry the lab's tags, so whatever deletes the
// lab deletes them too, also if we are killed right now.
func Ask(ctx context.Context, client EC2, labID, vpcID string) Result {
	ctx, cancel := context.WithTimeout(ctx, Limit)
	defer cancel()

	scope, err := client.CreateNetworkInsightsAccessScope(ctx, &ec2.CreateNetworkInsightsAccessScopeInput{
		MatchPaths: []types.AccessScopePathRequest{{
			Source:      &types.PathStatementRequest{ResourceStatement: &types.ResourceStatementRequest{Resources: []string{vpcID}}},
			Destination: &types.PathStatementRequest{ResourceStatement: &types.ResourceStatementRequest{ResourceTypes: waysOut}},
		}},
		TagSpecifications: labTags(types.ResourceTypeNetworkInsightsAccessScope, labID),
	})
	if err != nil {
		return notRun("cannot create the access scope", err)
	}
	started, err := client.StartNetworkInsightsAccessScopeAnalysis(ctx, &ec2.StartNetworkInsightsAccessScopeAnalysisInput{
		NetworkInsightsAccessScopeId: scope.NetworkInsightsAccessScope.NetworkInsightsAccessScopeId,
		TagSpecifications:            labTags(types.ResourceTypeNetworkInsightsAccessScopeAnalysis, labID),
	})
	if err != nil {
		return notRun("cannot start the analysis", err)
	}
	id := started.NetworkInsightsAccessScopeAnalysis.NetworkInsightsAccessScopeAnalysisId

	analysis, err := wait(ctx, client, id)
	if err != nil {
		return notRun("the analysis did not finish", err)
	}
	if analysis.Status != types.AnalysisStatusSucceeded {
		return Result{NotRun, "the analysis failed: " + withoutIDs(analysis.StatusMessage)}
	}
	count, ends, err := findings(ctx, client, id)
	return judge(analysis, count, ends, err)
}

// wait returns the analysis when it is over, well or badly.
func wait(ctx context.Context, client EC2, id *string) (types.NetworkInsightsAccessScopeAnalysis, error) {
	for {
		select {
		case <-ctx.Done():
			return types.NetworkInsightsAccessScopeAnalysis{}, ctx.Err()
		case <-time.After(pause):
		}
		out, err := client.DescribeNetworkInsightsAccessScopeAnalyses(ctx, &ec2.DescribeNetworkInsightsAccessScopeAnalysesInput{
			NetworkInsightsAccessScopeAnalysisIds: []string{aws.ToString(id)},
		})
		var refused smithy.APIError
		if errors.As(err, &refused) && strings.HasSuffix(refused.ErrorCode(), ".NotFound") {
			continue // AWS may need a moment to show a new one
		}
		if err != nil {
			return types.NetworkInsightsAccessScopeAnalysis{}, err
		}
		for _, analysis := range out.NetworkInsightsAccessScopeAnalyses {
			if analysis.Status != types.AnalysisStatusRunning {
				return analysis, nil
			}
		}
	}
}

// findings counts the paths and says what kinds of thing they end at. After an error, it
// returns what it has read so far.
func findings(ctx context.Context, client EC2, id *string) (count int, ends []string, err error) {
	pages := ec2.NewGetNetworkInsightsAccessScopeAnalysisFindingsPaginator(client,
		&ec2.GetNetworkInsightsAccessScopeAnalysisFindingsInput{NetworkInsightsAccessScopeAnalysisId: id})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return count, ends, err
		}
		for _, finding := range page.AnalysisFindings {
			count++
			if end := lastKind(finding.FindingComponents); !slices.Contains(ends, end) {
				ends = append(ends, end)
			}
		}
	}
	slices.Sort(ends)
	return count, ends, nil
}

// lastKind is the kind of thing at the end of a path, such as "internet-gateway". It is
// the part of the ARN before the ID: arn:aws:ec2:REGION:ACCOUNT:internet-gateway/igw-1
func lastKind(path []types.PathComponent) string {
	if len(path) > 0 && path[len(path)-1].Component != nil {
		arn := strings.SplitN(aws.ToString(path[len(path)-1].Component.Arn), ":", 6)
		if kind, _, ok := strings.Cut(arn[len(arn)-1], "/"); ok {
			return kind
		}
	}
	return "something without a name"
}

// judge says "no path found" only if everything agrees: AWS found nothing, listed nothing
// and had no warning. One path is enough for "path found".
func judge(analysis types.NetworkInsightsAccessScopeAnalysis, count int, ends []string, unread error) Result {
	size := ""
	if n := aws.ToInt32(analysis.AnalyzedEniCount); n > 0 { // what we pay for, see docs/analyzer.md
		size = fmt.Sprintf(" (%d network interfaces analysed)", n)
	}
	switch {
	case count > 0 && unread == nil:
		return Result{PathFound, fmt.Sprintf("%d paths, to: %s", count, strings.Join(ends, ", ")) + size}
	case count > 0:
		return Result{PathFound, fmt.Sprintf("at least %d paths, to: %s", count, strings.Join(ends, ", ")) + size}
	case analysis.FindingsFound == types.FindingsFoundTrue:
		return Result{PathFound, "AWS says that there are paths, but did not list them" + size}
	case unread != nil:
		return notRun("cannot read the findings", unread)
	case aws.ToString(analysis.WarningMessage) != "":
		return Result{NotRun, "nothing found, but the answer may be incomplete: " + withoutIDs(analysis.WarningMessage)}
	case analysis.FindingsFound != types.FindingsFoundFalse:
		return Result{NotRun, "AWS does not know if there are paths"}
	}
	return Result{NoPathFound, "AWS knows no path from the lab's network to a gateway, peering or endpoint" + size}
}

func labTags(kind types.ResourceType, labID string) []types.TagSpecification {
	return []types.TagSpecification{{ResourceType: kind, Tags: []types.Tag{
		{Key: aws.String("project"), Value: aws.String("no-way-out")},
		{Key: aws.String("layer"), Value: aws.String("lab")},
		{Key: aws.String("lab_id"), Value: aws.String(labID)},
	}}}
}

// notRun keeps only AWS's error code, because its messages name the account.
func notRun(what string, err error) Result {
	reason := "no answer"
	var refused smithy.APIError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		reason = "it took too long"
	case errors.Is(err, context.Canceled):
		reason = "the test was stopped"
	case errors.As(err, &refused):
		reason = refused.ErrorCode()
	}
	return Result{NotRun, what + ": " + reason}
}

var wordWithDigit = regexp.MustCompile(`\S*\d\S*`)

// withoutIDs makes a message of AWS fit for a log that others can read. Account IDs,
// resource IDs and addresses all have a digit in them, so every word with one goes.
func withoutIDs(message *string) string {
	if aws.ToString(message) == "" {
		return "AWS gave no reason"
	}
	return wordWithDigit.ReplaceAllString(*message, "...")
}
