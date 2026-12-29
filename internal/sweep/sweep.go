// Package sweep finds and deletes what a lab made in AWS. It goes by tags only, so
// it also works when OpenTofu lost its record of the lab. The timer, 'range delete'
// and the hourly check all use it. docs/deletion.md explains the rules.
package sweep

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"
)

// BaselineKey is where the data bucket holds the list of things that were in the
// account before this project: a JSON array of Resource, with only type and id.
const BaselineKey = "control/baseline.json"

// Resource is one thing in EC2. LabID and Layer are empty if it is not ours.
type Resource struct {
	Type  string `json:"type"` // EC2's own name for it, such as "subnet"
	ID    string `json:"id"`
	LabID string `json:"lab_id,omitempty"`
	Layer string `json:"layer,omitempty"`

	// RunningSince is zero for everything but a machine that runs. The baseline does
	// not keep it.
	RunningSince time.Time `json:"-"`
}

func (r Resource) String() string { return r.Type + " " + r.ID }

// listenerLimit is how long the listener may run at a time. It switches itself off
// after 8 hours (terraform/listener/setup.sh), so more than this means that it did not.
const listenerLimit = 12 * time.Hour

// ListenerLeftOn reports whether this is the listener's machine, and somebody forgot it.
// It costs money, and strangers on the internet can reach it.
func (r Resource) ListenerLeftOn() bool {
	return r.Layer == "listener" && !r.RunningSince.IsZero() && time.Since(r.RunningSince) > listenerLimit
}

// listenerKinds is everything that terraform/listener makes, and what AWS adds to it. A NAT
// gateway or an AWS endpoint in that network costs money and is none of these.
var listenerKinds = []string{
	"instance",
	"instance-connect-endpoint",
	"elastic-ip",
	"internet-gateway",
	"network-interface",
	"security-group",
	"subnet",
	"route-table",
	"vpc",
	"volume",
}

// ExpectedListener reports whether this is a part of the listener that may stay between
// labs. Its tags alone do not say so: untagged things in its network get its layer too.
func (r Resource) ExpectedListener() bool {
	return r.Layer == "listener" && slices.Contains(listenerKinds, r.Type) && !r.ListenerLeftOn()
}

// deleteOrder is every kind that a lab or an image build can have. A kind comes after the ones that
// use it. Routes and firewall rules have no line of their own: routes go with their
// table, and rules are removed just before the groups.
var deleteOrder = []string{
	"instance",
	"instance-connect-endpoint",
	"internet-gateway",
	"network-interface",
	"security-group",
	"subnet",
	"route-table",
	"vpc",
	"volume",
	"dhcp-options",
	"network-insights-access-scope-analysis",
	"network-insights-access-scope",
}

// List returns everything that belongs to one lab.
func List(ctx context.Context, client API, labID string) ([]Resource, error) {
	found, err := findLab(ctx, client, labID)
	return resources(found), err
}

// ListProject returns everything of ours, whatever its layer. So a thing is either
// here or in ListOthers, and none can hide between the two.
func ListProject(ctx context.Context, client API) ([]Resource, error) {
	found, err := find(ctx, client, func(t thing) bool { return t.ours })
	return resources(found), err
}

// ListOthers returns everything in the region that is not ours: what the account
// held before, and anything that was made without our tags. It leaves out network
// interfaces that AWS services make and remove by themselves in other networks, and
// questions that somebody else asked AWS's network analyzer.
func ListOthers(ctx context.Context, client API) ([]Resource, error) {
	found, err := find(ctx, client, func(t thing) bool { return !t.ours && !t.madeByAWS && !t.harmless })
	return resources(found), err
}

// Delete makes one pass over a lab and returns what is still there. It does not
// wait: machines need about a minute to stop and hold on to their network until
// then. So call it again, with a pause, until nothing is left.
//
// An error means that something went wrong which waiting may not fix. Then 'left'
// can be incomplete, and must not be read as "nothing left".
func Delete(ctx context.Context, client API, labID string) (left []Resource, err error) {
	return deleteAll(ctx, client, func() ([]thing, error) { return findLab(ctx, client, labID) })
}

// DeleteImageBuild is Delete for what a killed image build left behind: its machine
// and network. It keeps finished images and snapshots.
func DeleteImageBuild(ctx context.Context, client API) (left []Resource, err error) {
	return deleteAll(ctx, client, func() ([]thing, error) {
		return find(ctx, client, func(t thing) bool {
			return t.ours && t.Layer == "image" && t.Type != "image" && t.Type != "snapshot"
		})
	})
}

// deleteAll makes one pass over what 'look' finds.
func deleteAll(ctx context.Context, client API, look func() ([]thing, error)) (left []Resource, err error) {
	things, err := look()
	if err != nil {
		return nil, err
	}

	// One failed delete must not stop the others
	var failed []error
	for _, kind := range deleteOrder {
		if kind == "security-group" {
			// Two groups can name each other in their rules, and then neither can go
			failed = append(failed, removeRules(ctx, client, things))
		}
		for _, t := range things {
			if t.Type != kind || t.busy {
				continue
			}
			if err := deleteOne(ctx, client, t); err != nil && !passes(err) {
				failed = append(failed, fmt.Errorf("delete %s: %w", t, err))
			}
		}
	}
	for _, t := range things {
		if !slices.Contains(deleteOrder, t.Type) {
			failed = append(failed, fmt.Errorf("%s: we never make this, so look at it and delete it by hand", t))
		}
	}

	// Ask AWS again instead of trusting the answers above
	things, err = look()
	if err != nil {
		return nil, errors.Join(append(failed, err)...)
	}
	if len(things) == 0 {
		return nil, nil
	}
	return resources(things), errors.Join(failed...)
}

func findLab(ctx context.Context, client API, labID string) ([]thing, error) {
	if labID == "" {
		return nil, errors.New("no lab ID given")
	}
	return find(ctx, client, func(t thing) bool {
		return t.ours && t.Layer == "lab" && t.LabID == labID
	})
}

func resources(found []thing) []Resource {
	var list []Resource
	for _, t := range found {
		list = append(list, t.Resource)
	}
	return list
}

func deleteOne(ctx context.Context, client API, t thing) error {
	id := aws.String(t.ID)
	var err error
	switch t.Type {
	case "instance":
		_, err = client.TerminateInstances(ctx, &ec2.TerminateInstancesInput{InstanceIds: []string{t.ID}})
	case "instance-connect-endpoint":
		_, err = client.DeleteInstanceConnectEndpoint(ctx, &ec2.DeleteInstanceConnectEndpointInput{InstanceConnectEndpointId: id})
	case "internet-gateway":
		if t.vpc != "" {
			_, err = client.DetachInternetGateway(ctx, &ec2.DetachInternetGatewayInput{InternetGatewayId: id, VpcId: aws.String(t.vpc)})
			if err != nil {
				return err
			}
		}
		_, err = client.DeleteInternetGateway(ctx, &ec2.DeleteInternetGatewayInput{InternetGatewayId: id})
	case "network-interface":
		_, err = client.DeleteNetworkInterface(ctx, &ec2.DeleteNetworkInterfaceInput{NetworkInterfaceId: id})
	case "security-group":
		_, err = client.DeleteSecurityGroup(ctx, &ec2.DeleteSecurityGroupInput{GroupId: id})
	case "subnet":
		_, err = client.DeleteSubnet(ctx, &ec2.DeleteSubnetInput{SubnetId: id})
	case "route-table":
		_, err = client.DeleteRouteTable(ctx, &ec2.DeleteRouteTableInput{RouteTableId: id})
	case "vpc":
		_, err = client.DeleteVpc(ctx, &ec2.DeleteVpcInput{VpcId: id})
	case "volume":
		_, err = client.DeleteVolume(ctx, &ec2.DeleteVolumeInput{VolumeId: id})
	case "dhcp-options":
		_, err = client.DeleteDhcpOptions(ctx, &ec2.DeleteDhcpOptionsInput{DhcpOptionsId: id})
	case "network-insights-access-scope-analysis":
		_, err = client.DeleteNetworkInsightsAccessScopeAnalysis(ctx, &ec2.DeleteNetworkInsightsAccessScopeAnalysisInput{NetworkInsightsAccessScopeAnalysisId: id})
	case "network-insights-access-scope":
		_, err = client.DeleteNetworkInsightsAccessScope(ctx, &ec2.DeleteNetworkInsightsAccessScopeInput{NetworkInsightsAccessScopeId: id})
	}
	return err
}

// removeRules empties every security group among these things.
func removeRules(ctx context.Context, client API, things []thing) error {
	var failed []error
	for _, t := range things {
		if t.Type != "security-group" {
			continue
		}
		var in, out []string
		err := pages(ctx, ec2.NewDescribeSecurityGroupRulesPaginator(client, &ec2.DescribeSecurityGroupRulesInput{
			Filters: []types.Filter{{Name: aws.String("group-id"), Values: []string{t.ID}}},
		}), func(page *ec2.DescribeSecurityGroupRulesOutput) {
			for _, rule := range page.SecurityGroupRules {
				if aws.ToBool(rule.IsEgress) {
					out = append(out, aws.ToString(rule.SecurityGroupRuleId))
				} else {
					in = append(in, aws.ToString(rule.SecurityGroupRuleId))
				}
			}
		})
		if err == nil && len(in) > 0 {
			_, err = client.RevokeSecurityGroupIngress(ctx, &ec2.RevokeSecurityGroupIngressInput{
				GroupId: aws.String(t.ID), SecurityGroupRuleIds: in,
			})
		}
		if err == nil && len(out) > 0 {
			_, err = client.RevokeSecurityGroupEgress(ctx, &ec2.RevokeSecurityGroupEgressInput{
				GroupId: aws.String(t.ID), SecurityGroupRuleIds: out,
			})
		}
		if err != nil && !passes(err) {
			failed = append(failed, fmt.Errorf("remove the rules of %s: %w", t, err))
		}
	}
	return errors.Join(failed...)
}

// passes reports whether an error goes away by itself: something else must be
// deleted first, or the thing is gone already. Either way the next look at AWS
// shows what is true. Codes:
// https://docs.aws.amazon.com/ec2/latest/devguide/errors-overview.html
func passes(err error) bool {
	var api smithy.APIError
	if !errors.As(err, &api) {
		return false
	}
	code := api.ErrorCode()
	return code == "DependencyViolation" || code == "Gateway.NotAttached" || strings.HasSuffix(code, ".NotFound")
}
