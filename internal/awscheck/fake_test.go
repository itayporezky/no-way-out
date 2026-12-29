package awscheck

import (
	"context"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// fake is an EC2 that answers from lists. Every page holds one item, so code that
// forgets to ask for the next page fails the tests.
type fake struct {
	dns map[string]*bool // by network and switch, such as "vpc-lab enableDnsSupport"

	vpcs       []types.Vpc
	subnets    []types.Subnet
	dhcp       []types.DhcpOptions
	tables     []types.RouteTable
	instances  []types.Instance
	images     []types.Image
	interfaces []types.NetworkInterface
	tunnels    []types.Ec2InstanceConnectEndpoint
	groups     []types.SecurityGroup
	rules      []types.SecurityGroupRule

	internet   []types.InternetGateway
	egressOnly []types.EgressOnlyInternetGateway
	nat        []types.NatGateway
	transit    []types.TransitGatewayVpcAttachment
	carrier    []types.CarrierGateway
	peerings   []types.VpcPeeringConnection
	endpoints  []types.VpcEndpoint
	vpn        []types.VpnGateway

	fail map[string]error // by call name. A list then breaks after its first page.
}

func page[T any](f *fake, call string, all []T, token *string) ([]T, *string, error) {
	n, _ := strconv.Atoi(aws.ToString(token))
	if err := f.fail[call]; err != nil && (n > 0 || len(all) < 2) {
		return nil, nil, err
	}
	if n+1 < len(all) {
		return all[n : n+1], aws.String(strconv.Itoa(n + 1)), nil
	}
	return all[min(n, len(all)):], nil, nil
}

type opt = func(*ec2.Options)

func (f *fake) DescribeVpcAttribute(_ context.Context, in *ec2.DescribeVpcAttributeInput, _ ...opt) (*ec2.DescribeVpcAttributeOutput, error) {
	out := &ec2.DescribeVpcAttributeOutput{}
	value := &types.AttributeBooleanValue{Value: f.dns[*in.VpcId+" "+string(in.Attribute)]}
	if in.Attribute == types.VpcAttributeNameEnableDnsSupport {
		out.EnableDnsSupport = value
	} else {
		out.EnableDnsHostnames = value
	}
	return out, f.fail["DescribeVpcAttribute"]
}

func (f *fake) DescribeVpnGateways(context.Context, *ec2.DescribeVpnGatewaysInput, ...opt) (*ec2.DescribeVpnGatewaysOutput, error) {
	return &ec2.DescribeVpnGatewaysOutput{VpnGateways: f.vpn}, f.fail["DescribeVpnGateways"]
}

func (f *fake) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...opt) (*ec2.DescribeInstancesOutput, error) {
	items, next, err := page(f, "DescribeInstances", f.instances, in.NextToken)
	return &ec2.DescribeInstancesOutput{Reservations: []types.Reservation{{Instances: items}}, NextToken: next}, err
}

func (f *fake) DescribeSecurityGroupRules(_ context.Context, in *ec2.DescribeSecurityGroupRulesInput, _ ...opt) (*ec2.DescribeSecurityGroupRulesOutput, error) {
	var asked []types.SecurityGroupRule
	for _, r := range f.rules {
		for _, group := range in.Filters[0].Values {
			if *in.Filters[0].Name == "group-id" && *r.GroupId == group {
				asked = append(asked, r)
			}
		}
	}
	items, next, err := page(f, "DescribeSecurityGroupRules", asked, in.NextToken)
	return &ec2.DescribeSecurityGroupRulesOutput{SecurityGroupRules: items, NextToken: next}, err
}

func (f *fake) DescribeVpcs(_ context.Context, in *ec2.DescribeVpcsInput, _ ...opt) (*ec2.DescribeVpcsOutput, error) {
	items, next, err := page(f, "DescribeVpcs", f.vpcs, in.NextToken)
	return &ec2.DescribeVpcsOutput{Vpcs: items, NextToken: next}, err
}

func (f *fake) DescribeSubnets(_ context.Context, in *ec2.DescribeSubnetsInput, _ ...opt) (*ec2.DescribeSubnetsOutput, error) {
	items, next, err := page(f, "DescribeSubnets", f.subnets, in.NextToken)
	return &ec2.DescribeSubnetsOutput{Subnets: items, NextToken: next}, err
}

func (f *fake) DescribeDhcpOptions(_ context.Context, in *ec2.DescribeDhcpOptionsInput, _ ...opt) (*ec2.DescribeDhcpOptionsOutput, error) {
	items, next, err := page(f, "DescribeDhcpOptions", f.dhcp, in.NextToken)
	return &ec2.DescribeDhcpOptionsOutput{DhcpOptions: items, NextToken: next}, err
}

func (f *fake) DescribeRouteTables(_ context.Context, in *ec2.DescribeRouteTablesInput, _ ...opt) (*ec2.DescribeRouteTablesOutput, error) {
	items, next, err := page(f, "DescribeRouteTables", f.tables, in.NextToken)
	return &ec2.DescribeRouteTablesOutput{RouteTables: items, NextToken: next}, err
}

func (f *fake) DescribeImages(_ context.Context, in *ec2.DescribeImagesInput, _ ...opt) (*ec2.DescribeImagesOutput, error) {
	items, next, err := page(f, "DescribeImages", f.images, in.NextToken)
	return &ec2.DescribeImagesOutput{Images: items, NextToken: next}, err
}

func (f *fake) DescribeNetworkInterfaces(_ context.Context, in *ec2.DescribeNetworkInterfacesInput, _ ...opt) (*ec2.DescribeNetworkInterfacesOutput, error) {
	items, next, err := page(f, "DescribeNetworkInterfaces", f.interfaces, in.NextToken)
	return &ec2.DescribeNetworkInterfacesOutput{NetworkInterfaces: items, NextToken: next}, err
}

func (f *fake) DescribeInstanceConnectEndpoints(_ context.Context, in *ec2.DescribeInstanceConnectEndpointsInput, _ ...opt) (*ec2.DescribeInstanceConnectEndpointsOutput, error) {
	items, next, err := page(f, "DescribeInstanceConnectEndpoints", f.tunnels, in.NextToken)
	return &ec2.DescribeInstanceConnectEndpointsOutput{InstanceConnectEndpoints: items, NextToken: next}, err
}

func (f *fake) DescribeSecurityGroups(_ context.Context, in *ec2.DescribeSecurityGroupsInput, _ ...opt) (*ec2.DescribeSecurityGroupsOutput, error) {
	items, next, err := page(f, "DescribeSecurityGroups", f.groups, in.NextToken)
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: items, NextToken: next}, err
}

func (f *fake) DescribeInternetGateways(_ context.Context, in *ec2.DescribeInternetGatewaysInput, _ ...opt) (*ec2.DescribeInternetGatewaysOutput, error) {
	items, next, err := page(f, "DescribeInternetGateways", f.internet, in.NextToken)
	return &ec2.DescribeInternetGatewaysOutput{InternetGateways: items, NextToken: next}, err
}

func (f *fake) DescribeEgressOnlyInternetGateways(_ context.Context, in *ec2.DescribeEgressOnlyInternetGatewaysInput, _ ...opt) (*ec2.DescribeEgressOnlyInternetGatewaysOutput, error) {
	items, next, err := page(f, "DescribeEgressOnlyInternetGateways", f.egressOnly, in.NextToken)
	return &ec2.DescribeEgressOnlyInternetGatewaysOutput{EgressOnlyInternetGateways: items, NextToken: next}, err
}

func (f *fake) DescribeNatGateways(_ context.Context, in *ec2.DescribeNatGatewaysInput, _ ...opt) (*ec2.DescribeNatGatewaysOutput, error) {
	items, next, err := page(f, "DescribeNatGateways", f.nat, in.NextToken)
	return &ec2.DescribeNatGatewaysOutput{NatGateways: items, NextToken: next}, err
}

func (f *fake) DescribeTransitGatewayVpcAttachments(_ context.Context, in *ec2.DescribeTransitGatewayVpcAttachmentsInput, _ ...opt) (*ec2.DescribeTransitGatewayVpcAttachmentsOutput, error) {
	items, next, err := page(f, "DescribeTransitGatewayVpcAttachments", f.transit, in.NextToken)
	return &ec2.DescribeTransitGatewayVpcAttachmentsOutput{TransitGatewayVpcAttachments: items, NextToken: next}, err
}

func (f *fake) DescribeCarrierGateways(_ context.Context, in *ec2.DescribeCarrierGatewaysInput, _ ...opt) (*ec2.DescribeCarrierGatewaysOutput, error) {
	items, next, err := page(f, "DescribeCarrierGateways", f.carrier, in.NextToken)
	return &ec2.DescribeCarrierGatewaysOutput{CarrierGateways: items, NextToken: next}, err
}

func (f *fake) DescribeVpcPeeringConnections(_ context.Context, in *ec2.DescribeVpcPeeringConnectionsInput, _ ...opt) (*ec2.DescribeVpcPeeringConnectionsOutput, error) {
	items, next, err := page(f, "DescribeVpcPeeringConnections", f.peerings, in.NextToken)
	return &ec2.DescribeVpcPeeringConnectionsOutput{VpcPeeringConnections: items, NextToken: next}, err
}

func (f *fake) DescribeVpcEndpoints(_ context.Context, in *ec2.DescribeVpcEndpointsInput, _ ...opt) (*ec2.DescribeVpcEndpointsOutput, error) {
	items, next, err := page(f, "DescribeVpcEndpoints", f.endpoints, in.NextToken)
	return &ec2.DescribeVpcEndpointsOutput{VpcEndpoints: items, NextToken: next}, err
}
