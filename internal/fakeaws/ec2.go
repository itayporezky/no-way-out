package fakeaws

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// Thing is one thing in the fake EC2.
type Thing struct {
	Type, ID string
	VPC      string
	Tags     map[string]string

	UsedBy   []string // IDs that must be gone before this can be deleted
	GoesWith string   // disappears together with this ID, as a network card does with its machine
	Slow     int      // how many looks it survives after its delete call

	Default   bool   // made by AWS with the network: the default group or the main route table
	MadeByAWS bool   // a network interface of an AWS service
	Group     string // for a security group rule: its group
	Egress    bool   // for a security group rule: its direction

	Stopped  bool      // for a machine
	Launched time.Time // for a machine

	deleting bool
}

// EC2 answers from a list. Every answer has one item per page, so code that forgets
// to ask for the next page fails its tests.
type EC2 struct {
	Things []*Thing
	Fail   map[string]error // by call name, such as "DeleteVpc"
}

// IDs lists what exists.
func (f *EC2) IDs() []string {
	var ids []string
	for _, t := range f.Things {
		ids = append(ids, t.ID)
	}
	return ids
}

func (f *EC2) get(id string) *Thing {
	for _, t := range f.Things {
		if t.ID == id {
			return t
		}
	}
	return nil
}

func (f *EC2) remove(id string) {
	f.Things = slices.DeleteFunc(f.Things, func(t *Thing) bool { return t.ID == id || t.GoesWith == id })
}

// page returns the item that the token points at, and the token for the next one.
func (f *EC2) page(call, kind string, token *string, keep func(*Thing) bool) ([]*Thing, *string, error) {
	if err := f.Fail[call]; err != nil {
		return nil, nil, err
	}
	if token == nil {
		// A new look. Things that are being deleted get closer to being gone.
		for _, t := range slices.Clone(f.Things) {
			if t.Type == kind && t.deleting {
				if t.Slow--; t.Slow < 0 {
					f.remove(t.ID)
				}
			}
		}
	}
	var all []*Thing
	for _, t := range f.Things {
		if t.Type == kind && (keep == nil || keep(t)) {
			all = append(all, t)
		}
	}
	n, _ := strconv.Atoi(aws.ToString(token))
	if n >= len(all) {
		return nil, nil, nil
	}
	if n+1 < len(all) {
		return all[n : n+1], aws.String(strconv.Itoa(n + 1)), nil
	}
	return all[n:], nil, nil
}

func (f *EC2) delete(call, id string) error {
	if err := f.Fail[call]; err != nil {
		return err
	}
	t := f.get(id)
	if t == nil {
		return code("InvalidThing.NotFound")
	}
	for _, user := range t.UsedBy {
		if f.get(user) != nil {
			return code("DependencyViolation")
		}
	}
	if t.Slow > 0 {
		t.deleting = true
	} else {
		f.remove(id)
	}
	return nil
}

func tags(t *Thing) []types.Tag {
	var list []types.Tag
	for key, value := range t.Tags {
		list = append(list, types.Tag{Key: aws.String(key), Value: aws.String(value)})
	}
	return list
}

func vpc(t *Thing) *string {
	if t.VPC == "" {
		return nil
	}
	return aws.String(t.VPC)
}

type opt = func(*ec2.Options)

func (f *EC2) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...opt) (*ec2.DescribeInstancesOutput, error) {
	found, next, err := f.page("DescribeInstances", "instance", in.NextToken, nil)
	out := &ec2.DescribeInstancesOutput{NextToken: next}
	for _, t := range found {
		state := types.InstanceStateNameRunning
		if t.deleting {
			state = types.InstanceStateNameShuttingDown
		} else if t.Stopped {
			state = types.InstanceStateNameStopped
		}
		out.Reservations = append(out.Reservations, types.Reservation{Instances: []types.Instance{{
			InstanceId: &t.ID, VpcId: vpc(t), Tags: tags(t), State: &types.InstanceState{Name: state}, LaunchTime: &t.Launched,
		}}})
	}
	return out, err
}

func (f *EC2) DescribeInstanceConnectEndpoints(_ context.Context, in *ec2.DescribeInstanceConnectEndpointsInput, _ ...opt) (*ec2.DescribeInstanceConnectEndpointsOutput, error) {
	found, next, err := f.page("DescribeInstanceConnectEndpoints", "instance-connect-endpoint", in.NextToken, nil)
	out := &ec2.DescribeInstanceConnectEndpointsOutput{NextToken: next}
	for _, t := range found {
		state := types.Ec2InstanceConnectEndpointStateCreateComplete
		if t.deleting {
			state = types.Ec2InstanceConnectEndpointStateDeleteInProgress
		}
		out.InstanceConnectEndpoints = append(out.InstanceConnectEndpoints, types.Ec2InstanceConnectEndpoint{
			InstanceConnectEndpointId: &t.ID, VpcId: vpc(t), Tags: tags(t), State: state,
		})
	}
	return out, err
}

func (f *EC2) DescribeInternetGateways(_ context.Context, in *ec2.DescribeInternetGatewaysInput, _ ...opt) (*ec2.DescribeInternetGatewaysOutput, error) {
	found, next, err := f.page("DescribeInternetGateways", "internet-gateway", in.NextToken, nil)
	out := &ec2.DescribeInternetGatewaysOutput{NextToken: next}
	for _, t := range found {
		gateway := types.InternetGateway{InternetGatewayId: &t.ID, Tags: tags(t)}
		if t.VPC != "" {
			gateway.Attachments = []types.InternetGatewayAttachment{{VpcId: vpc(t)}}
		}
		out.InternetGateways = append(out.InternetGateways, gateway)
	}
	return out, err
}

func (f *EC2) DescribeNatGateways(_ context.Context, in *ec2.DescribeNatGatewaysInput, _ ...opt) (*ec2.DescribeNatGatewaysOutput, error) {
	found, next, err := f.page("DescribeNatGateways", "natgateway", in.NextToken, nil)
	out := &ec2.DescribeNatGatewaysOutput{NextToken: next}
	for _, t := range found {
		out.NatGateways = append(out.NatGateways, types.NatGateway{NatGatewayId: &t.ID, VpcId: vpc(t), Tags: tags(t)})
	}
	return out, err
}

func (f *EC2) DescribeVpcEndpoints(_ context.Context, in *ec2.DescribeVpcEndpointsInput, _ ...opt) (*ec2.DescribeVpcEndpointsOutput, error) {
	found, next, err := f.page("DescribeVpcEndpoints", "vpc-endpoint", in.NextToken, nil)
	out := &ec2.DescribeVpcEndpointsOutput{NextToken: next}
	for _, t := range found {
		out.VpcEndpoints = append(out.VpcEndpoints, types.VpcEndpoint{VpcEndpointId: &t.ID, VpcId: vpc(t), Tags: tags(t)})
	}
	return out, err
}

func (f *EC2) DescribeAddresses(context.Context, *ec2.DescribeAddressesInput, ...opt) (*ec2.DescribeAddressesOutput, error) {
	out := &ec2.DescribeAddressesOutput{}
	for _, t := range f.Things {
		if t.Type == "elastic-ip" {
			out.Addresses = append(out.Addresses, types.Address{AllocationId: &t.ID, Tags: tags(t)})
		}
	}
	return out, f.Fail["DescribeAddresses"]
}

func (f *EC2) DescribeNetworkInterfaces(_ context.Context, in *ec2.DescribeNetworkInterfacesInput, _ ...opt) (*ec2.DescribeNetworkInterfacesOutput, error) {
	found, next, err := f.page("DescribeNetworkInterfaces", "network-interface", in.NextToken, nil)
	out := &ec2.DescribeNetworkInterfacesOutput{NextToken: next}
	for _, t := range found {
		status := types.NetworkInterfaceStatusAvailable
		if t.GoesWith != "" {
			status = types.NetworkInterfaceStatusInUse
		}
		out.NetworkInterfaces = append(out.NetworkInterfaces, types.NetworkInterface{
			NetworkInterfaceId: &t.ID, VpcId: vpc(t), TagSet: tags(t), Status: status, RequesterManaged: &t.MadeByAWS,
		})
	}
	return out, err
}

func (f *EC2) DescribeSecurityGroups(_ context.Context, in *ec2.DescribeSecurityGroupsInput, _ ...opt) (*ec2.DescribeSecurityGroupsOutput, error) {
	found, next, err := f.page("DescribeSecurityGroups", "security-group", in.NextToken, nil)
	out := &ec2.DescribeSecurityGroupsOutput{NextToken: next}
	for _, t := range found {
		name := "name of " + t.ID
		if t.Default {
			name = "default"
		}
		out.SecurityGroups = append(out.SecurityGroups, types.SecurityGroup{GroupId: &t.ID, GroupName: &name, VpcId: vpc(t), Tags: tags(t)})
	}
	return out, err
}

func (f *EC2) DescribeSecurityGroupRules(_ context.Context, in *ec2.DescribeSecurityGroupRulesInput, _ ...opt) (*ec2.DescribeSecurityGroupRulesOutput, error) {
	found, next, err := f.page("DescribeSecurityGroupRules", "security-group-rule", in.NextToken, func(t *Thing) bool {
		return len(in.Filters) == 1 && *in.Filters[0].Name == "group-id" && slices.Contains(in.Filters[0].Values, t.Group)
	})
	out := &ec2.DescribeSecurityGroupRulesOutput{NextToken: next}
	for _, t := range found {
		out.SecurityGroupRules = append(out.SecurityGroupRules, types.SecurityGroupRule{SecurityGroupRuleId: &t.ID, GroupId: &t.Group, IsEgress: &t.Egress})
	}
	return out, err
}

func (f *EC2) DescribeSubnets(_ context.Context, in *ec2.DescribeSubnetsInput, _ ...opt) (*ec2.DescribeSubnetsOutput, error) {
	found, next, err := f.page("DescribeSubnets", "subnet", in.NextToken, nil)
	out := &ec2.DescribeSubnetsOutput{NextToken: next}
	for _, t := range found {
		out.Subnets = append(out.Subnets, types.Subnet{SubnetId: &t.ID, VpcId: vpc(t), Tags: tags(t)})
	}
	return out, err
}

func (f *EC2) DescribeRouteTables(_ context.Context, in *ec2.DescribeRouteTablesInput, _ ...opt) (*ec2.DescribeRouteTablesOutput, error) {
	found, next, err := f.page("DescribeRouteTables", "route-table", in.NextToken, nil)
	out := &ec2.DescribeRouteTablesOutput{NextToken: next}
	for _, t := range found {
		out.RouteTables = append(out.RouteTables, types.RouteTable{
			RouteTableId: &t.ID, VpcId: vpc(t), Tags: tags(t),
			Associations: []types.RouteTableAssociation{{Main: &t.Default}},
		})
	}
	return out, err
}

func (f *EC2) DescribeVpcs(_ context.Context, in *ec2.DescribeVpcsInput, _ ...opt) (*ec2.DescribeVpcsOutput, error) {
	found, next, err := f.page("DescribeVpcs", "vpc", in.NextToken, nil)
	out := &ec2.DescribeVpcsOutput{NextToken: next}
	for _, t := range found {
		out.Vpcs = append(out.Vpcs, types.Vpc{VpcId: &t.ID, Tags: tags(t)})
	}
	return out, err
}

func (f *EC2) DescribeVolumes(_ context.Context, in *ec2.DescribeVolumesInput, _ ...opt) (*ec2.DescribeVolumesOutput, error) {
	found, next, err := f.page("DescribeVolumes", "volume", in.NextToken, nil)
	out := &ec2.DescribeVolumesOutput{NextToken: next}
	for _, t := range found {
		state := types.VolumeStateAvailable
		if t.GoesWith != "" {
			state = types.VolumeStateInUse
		}
		out.Volumes = append(out.Volumes, types.Volume{VolumeId: &t.ID, Tags: tags(t), State: state})
	}
	return out, err
}

func (f *EC2) DescribeDhcpOptions(_ context.Context, in *ec2.DescribeDhcpOptionsInput, _ ...opt) (*ec2.DescribeDhcpOptionsOutput, error) {
	found, next, err := f.page("DescribeDhcpOptions", "dhcp-options", in.NextToken, nil)
	out := &ec2.DescribeDhcpOptionsOutput{NextToken: next}
	for _, t := range found {
		out.DhcpOptions = append(out.DhcpOptions, types.DhcpOptions{DhcpOptionsId: &t.ID, Tags: tags(t)})
	}
	return out, err
}

func (f *EC2) DescribeImages(_ context.Context, in *ec2.DescribeImagesInput, _ ...opt) (*ec2.DescribeImagesOutput, error) {
	found, next, err := f.page("DescribeImages", "image", in.NextToken, nil)
	out := &ec2.DescribeImagesOutput{NextToken: next}
	for _, t := range found {
		out.Images = append(out.Images, types.Image{ImageId: &t.ID, Tags: tags(t)})
	}
	return out, err
}

func (f *EC2) DescribeSnapshots(_ context.Context, in *ec2.DescribeSnapshotsInput, _ ...opt) (*ec2.DescribeSnapshotsOutput, error) {
	found, next, err := f.page("DescribeSnapshots", "snapshot", in.NextToken, nil)
	out := &ec2.DescribeSnapshotsOutput{NextToken: next}
	for _, t := range found {
		out.Snapshots = append(out.Snapshots, types.Snapshot{SnapshotId: &t.ID, Tags: tags(t)})
	}
	return out, err
}

func (f *EC2) DescribeNetworkInsightsAccessScopes(_ context.Context, in *ec2.DescribeNetworkInsightsAccessScopesInput, _ ...opt) (*ec2.DescribeNetworkInsightsAccessScopesOutput, error) {
	found, next, err := f.page("DescribeNetworkInsightsAccessScopes", "network-insights-access-scope", in.NextToken, nil)
	out := &ec2.DescribeNetworkInsightsAccessScopesOutput{NextToken: next}
	for _, t := range found {
		out.NetworkInsightsAccessScopes = append(out.NetworkInsightsAccessScopes, types.NetworkInsightsAccessScope{
			NetworkInsightsAccessScopeId: &t.ID, Tags: tags(t),
		})
	}
	return out, err
}

func (f *EC2) DescribeNetworkInsightsAccessScopeAnalyses(_ context.Context, in *ec2.DescribeNetworkInsightsAccessScopeAnalysesInput, _ ...opt) (*ec2.DescribeNetworkInsightsAccessScopeAnalysesOutput, error) {
	found, next, err := f.page("DescribeNetworkInsightsAccessScopeAnalyses", "network-insights-access-scope-analysis", in.NextToken, nil)
	out := &ec2.DescribeNetworkInsightsAccessScopeAnalysesOutput{NextToken: next}
	for _, t := range found {
		out.NetworkInsightsAccessScopeAnalyses = append(out.NetworkInsightsAccessScopeAnalyses, types.NetworkInsightsAccessScopeAnalysis{
			NetworkInsightsAccessScopeAnalysisId: &t.ID, Tags: tags(t),
		})
	}
	return out, err
}

func (f *EC2) TerminateInstances(_ context.Context, in *ec2.TerminateInstancesInput, _ ...opt) (*ec2.TerminateInstancesOutput, error) {
	for _, id := range in.InstanceIds {
		if err := f.delete("TerminateInstances", id); err != nil {
			return nil, err
		}
	}
	return &ec2.TerminateInstancesOutput{}, nil
}

func (f *EC2) DeleteInstanceConnectEndpoint(_ context.Context, in *ec2.DeleteInstanceConnectEndpointInput, _ ...opt) (*ec2.DeleteInstanceConnectEndpointOutput, error) {
	return &ec2.DeleteInstanceConnectEndpointOutput{}, f.delete("DeleteInstanceConnectEndpoint", *in.InstanceConnectEndpointId)
}

func (f *EC2) DetachInternetGateway(_ context.Context, in *ec2.DetachInternetGatewayInput, _ ...opt) (*ec2.DetachInternetGatewayOutput, error) {
	if err := f.Fail["DetachInternetGateway"]; err != nil {
		return nil, err
	}
	gateway := f.get(*in.InternetGatewayId)
	if gateway == nil || gateway.VPC != *in.VpcId {
		return nil, code("Gateway.NotAttached")
	}
	// As the real one: not while a machine there may have a public address
	for _, t := range f.Things {
		if t.Type == "instance" && t.VPC == *in.VpcId {
			return nil, code("DependencyViolation")
		}
	}
	gateway.VPC = ""
	return &ec2.DetachInternetGatewayOutput{}, nil
}

func (f *EC2) DeleteInternetGateway(_ context.Context, in *ec2.DeleteInternetGatewayInput, _ ...opt) (*ec2.DeleteInternetGatewayOutput, error) {
	if gateway := f.get(*in.InternetGatewayId); gateway != nil && gateway.VPC != "" {
		return nil, code("DependencyViolation")
	}
	return &ec2.DeleteInternetGatewayOutput{}, f.delete("DeleteInternetGateway", *in.InternetGatewayId)
}

func (f *EC2) DeleteNetworkInterface(_ context.Context, in *ec2.DeleteNetworkInterfaceInput, _ ...opt) (*ec2.DeleteNetworkInterfaceOutput, error) {
	return &ec2.DeleteNetworkInterfaceOutput{}, f.delete("DeleteNetworkInterface", *in.NetworkInterfaceId)
}

func (f *EC2) revoke(call, group string, rules []string, egress bool) error {
	if err := f.Fail[call]; err != nil {
		return err
	}
	for _, id := range rules {
		rule := f.get(id)
		if rule == nil || rule.Group != group || rule.Egress != egress {
			return code("InvalidSecurityGroupRuleId.NotFound")
		}
		f.remove(id)
	}
	return nil
}

func (f *EC2) RevokeSecurityGroupIngress(_ context.Context, in *ec2.RevokeSecurityGroupIngressInput, _ ...opt) (*ec2.RevokeSecurityGroupIngressOutput, error) {
	return &ec2.RevokeSecurityGroupIngressOutput{}, f.revoke("RevokeSecurityGroupIngress", *in.GroupId, in.SecurityGroupRuleIds, false)
}

func (f *EC2) RevokeSecurityGroupEgress(_ context.Context, in *ec2.RevokeSecurityGroupEgressInput, _ ...opt) (*ec2.RevokeSecurityGroupEgressOutput, error) {
	return &ec2.RevokeSecurityGroupEgressOutput{}, f.revoke("RevokeSecurityGroupEgress", *in.GroupId, in.SecurityGroupRuleIds, true)
}

func (f *EC2) DeleteSecurityGroup(_ context.Context, in *ec2.DeleteSecurityGroupInput, _ ...opt) (*ec2.DeleteSecurityGroupOutput, error) {
	return &ec2.DeleteSecurityGroupOutput{}, f.delete("DeleteSecurityGroup", *in.GroupId)
}

func (f *EC2) DeleteSubnet(_ context.Context, in *ec2.DeleteSubnetInput, _ ...opt) (*ec2.DeleteSubnetOutput, error) {
	return &ec2.DeleteSubnetOutput{}, f.delete("DeleteSubnet", *in.SubnetId)
}

func (f *EC2) DeleteRouteTable(_ context.Context, in *ec2.DeleteRouteTableInput, _ ...opt) (*ec2.DeleteRouteTableOutput, error) {
	return &ec2.DeleteRouteTableOutput{}, f.delete("DeleteRouteTable", *in.RouteTableId)
}

func (f *EC2) DeleteVpc(_ context.Context, in *ec2.DeleteVpcInput, _ ...opt) (*ec2.DeleteVpcOutput, error) {
	return &ec2.DeleteVpcOutput{}, f.delete("DeleteVpc", *in.VpcId)
}

func (f *EC2) DeleteVolume(_ context.Context, in *ec2.DeleteVolumeInput, _ ...opt) (*ec2.DeleteVolumeOutput, error) {
	return &ec2.DeleteVolumeOutput{}, f.delete("DeleteVolume", *in.VolumeId)
}

func (f *EC2) DeleteDhcpOptions(_ context.Context, in *ec2.DeleteDhcpOptionsInput, _ ...opt) (*ec2.DeleteDhcpOptionsOutput, error) {
	return &ec2.DeleteDhcpOptionsOutput{}, f.delete("DeleteDhcpOptions", *in.DhcpOptionsId)
}

func (f *EC2) DeleteNetworkInsightsAccessScopeAnalysis(_ context.Context, in *ec2.DeleteNetworkInsightsAccessScopeAnalysisInput, _ ...opt) (*ec2.DeleteNetworkInsightsAccessScopeAnalysisOutput, error) {
	return &ec2.DeleteNetworkInsightsAccessScopeAnalysisOutput{},
		f.delete("DeleteNetworkInsightsAccessScopeAnalysis", *in.NetworkInsightsAccessScopeAnalysisId)
}

func (f *EC2) DeleteNetworkInsightsAccessScope(_ context.Context, in *ec2.DeleteNetworkInsightsAccessScopeInput, _ ...opt) (*ec2.DeleteNetworkInsightsAccessScopeOutput, error) {
	return &ec2.DeleteNetworkInsightsAccessScopeOutput{}, f.delete("DeleteNetworkInsightsAccessScope", *in.NetworkInsightsAccessScopeId)
}

// Lab returns one of everything a lab can have, wired together as in AWS. Every ID
// ends with the lab ID.
func Lab(labID string) []*Thing {
	id := func(name string) string { return name + "-" + labID }
	things := []*Thing{
		// Two groups that name each other in their rules
		{Type: "security-group", ID: id("sg1"), VPC: id("vpc"), UsedBy: []string{id("i"), id("sgr2")}},
		{Type: "security-group", ID: id("sg2"), VPC: id("vpc"), UsedBy: []string{id("eice"), id("sgr1")}},
		{Type: "security-group-rule", ID: id("sgr1"), Group: id("sg1")},
		{Type: "security-group-rule", ID: id("sgr2"), Group: id("sg2"), Egress: true},
		{Type: "vpc", ID: id("vpc"), UsedBy: []string{id("subnet"), id("sg1"), id("sg2"), id("rtb"), id("igw")}},
		{Type: "dhcp-options", ID: id("dopt"), UsedBy: []string{id("vpc")}},
		{Type: "route-table", ID: id("rtb"), VPC: id("vpc"), UsedBy: []string{id("subnet")}},
		{Type: "subnet", ID: id("subnet"), VPC: id("vpc"), UsedBy: []string{id("eni-i"), id("eni-eice"), id("eni-loose")}},
		{Type: "internet-gateway", ID: id("igw"), VPC: id("vpc")},
		{Type: "instance", ID: id("i"), VPC: id("vpc"), Slow: 2},
		{Type: "instance-connect-endpoint", ID: id("eice"), VPC: id("vpc"), Slow: 3},
		{Type: "volume", ID: id("vol-root"), GoesWith: id("i")},
		{Type: "volume", ID: id("vol-loose")},
		{Type: "network-interface", ID: id("eni-loose"), VPC: id("vpc")},
		{Type: "network-insights-access-scope", ID: id("nis"), UsedBy: []string{id("nisa")}},
		{Type: "network-insights-access-scope-analysis", ID: id("nisa")},
	}
	for _, t := range things {
		t.Tags = map[string]string{"project": "no-way-out", "layer": "lab", "lab_id": labID}
	}
	// What AWS adds, without our tags
	return append(things,
		&Thing{Type: "network-interface", ID: id("eni-i"), VPC: id("vpc"), GoesWith: id("i")},
		&Thing{Type: "network-interface", ID: id("eni-eice"), VPC: id("vpc"), GoesWith: id("eice"), MadeByAWS: true},
		&Thing{Type: "security-group", ID: id("sg-default"), VPC: id("vpc"), Default: true, GoesWith: id("vpc")},
		&Thing{Type: "route-table", ID: id("rtb-main"), VPC: id("vpc"), Default: true, GoesWith: id("vpc")},
	)
}
