package sweep

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// API is every EC2 call this package makes. The janitor's role in
// terraform/control must allow exactly these, and a test compares the two.
type API interface {
	ec2.DescribeInstancesAPIClient
	ec2.DescribeInstanceConnectEndpointsAPIClient
	ec2.DescribeInternetGatewaysAPIClient
	ec2.DescribeNatGatewaysAPIClient
	ec2.DescribeVpcEndpointsAPIClient
	ec2.DescribeNetworkInterfacesAPIClient
	ec2.DescribeSecurityGroupsAPIClient
	ec2.DescribeSecurityGroupRulesAPIClient
	ec2.DescribeSubnetsAPIClient
	ec2.DescribeRouteTablesAPIClient
	ec2.DescribeVpcPeeringConnectionsAPIClient
	ec2.DescribeVpcsAPIClient
	ec2.DescribeVolumesAPIClient
	ec2.DescribeDhcpOptionsAPIClient
	ec2.DescribeImagesAPIClient
	ec2.DescribeSnapshotsAPIClient
	ec2.DescribeNetworkInsightsAccessScopesAPIClient
	ec2.DescribeNetworkInsightsAccessScopeAnalysesAPIClient
	DescribeAddresses(context.Context, *ec2.DescribeAddressesInput, ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error)

	TerminateInstances(context.Context, *ec2.TerminateInstancesInput, ...func(*ec2.Options)) (*ec2.TerminateInstancesOutput, error)
	DeleteRoute(context.Context, *ec2.DeleteRouteInput, ...func(*ec2.Options)) (*ec2.DeleteRouteOutput, error)
	DeleteVpcPeeringConnection(context.Context, *ec2.DeleteVpcPeeringConnectionInput, ...func(*ec2.Options)) (*ec2.DeleteVpcPeeringConnectionOutput, error)
	DetachInternetGateway(context.Context, *ec2.DetachInternetGatewayInput, ...func(*ec2.Options)) (*ec2.DetachInternetGatewayOutput, error)
	DeleteInternetGateway(context.Context, *ec2.DeleteInternetGatewayInput, ...func(*ec2.Options)) (*ec2.DeleteInternetGatewayOutput, error)
	DeleteNetworkInterface(context.Context, *ec2.DeleteNetworkInterfaceInput, ...func(*ec2.Options)) (*ec2.DeleteNetworkInterfaceOutput, error)
	RevokeSecurityGroupIngress(context.Context, *ec2.RevokeSecurityGroupIngressInput, ...func(*ec2.Options)) (*ec2.RevokeSecurityGroupIngressOutput, error)
	RevokeSecurityGroupEgress(context.Context, *ec2.RevokeSecurityGroupEgressInput, ...func(*ec2.Options)) (*ec2.RevokeSecurityGroupEgressOutput, error)
	DeleteSecurityGroup(context.Context, *ec2.DeleteSecurityGroupInput, ...func(*ec2.Options)) (*ec2.DeleteSecurityGroupOutput, error)
	DeleteSubnet(context.Context, *ec2.DeleteSubnetInput, ...func(*ec2.Options)) (*ec2.DeleteSubnetOutput, error)
	DeleteRouteTable(context.Context, *ec2.DeleteRouteTableInput, ...func(*ec2.Options)) (*ec2.DeleteRouteTableOutput, error)
	DeleteVpc(context.Context, *ec2.DeleteVpcInput, ...func(*ec2.Options)) (*ec2.DeleteVpcOutput, error)
	DeleteVolume(context.Context, *ec2.DeleteVolumeInput, ...func(*ec2.Options)) (*ec2.DeleteVolumeOutput, error)
	DeleteDhcpOptions(context.Context, *ec2.DeleteDhcpOptionsInput, ...func(*ec2.Options)) (*ec2.DeleteDhcpOptionsOutput, error)
	DeleteNetworkInsightsAccessScopeAnalysis(context.Context, *ec2.DeleteNetworkInsightsAccessScopeAnalysisInput, ...func(*ec2.Options)) (*ec2.DeleteNetworkInsightsAccessScopeAnalysisOutput, error)
	DeleteNetworkInsightsAccessScope(context.Context, *ec2.DeleteNetworkInsightsAccessScopeInput, ...func(*ec2.Options)) (*ec2.DeleteNetworkInsightsAccessScopeOutput, error)
}

// thing is a Resource with what we need to know to judge and delete it.
type thing struct {
	Resource
	vpc       string // the network it is in, if any. For a peering, the one that asked for it
	peering   string // for a route: the peering that it leads to, if any
	project   string // its project tag
	ours      bool
	busy      bool // in use or already on its way out, so do not delete it now
	gone      bool // deleted, but AWS still shows it
	madeByAWS bool // a network interface that belongs to an AWS service
	harmless  bool // costs nothing and connects nothing, so only our own ones matter
}

// find asks EC2 for everything in the region and keeps what 'want' picks.
//
// Asking for everything and choosing here keeps the rule about what is ours in one
// place. The account is small, so this costs one or two calls per kind. The separate
// tagging service is not used, because its answers can be late.
func find(ctx context.Context, client API, want func(thing) bool) ([]thing, error) {
	var all []*thing
	add := func(kind string, id, vpc *string, tags []types.Tag) *thing {
		t := &thing{vpc: aws.ToString(vpc)}
		t.Type, t.ID = kind, aws.ToString(id)
		for _, tag := range tags {
			switch aws.ToString(tag.Key) {
			case "project":
				t.project = aws.ToString(tag.Value)
			case "layer":
				t.Layer = aws.ToString(tag.Value)
			case "lab_id":
				t.LabID = aws.ToString(tag.Value)
			}
		}
		all = append(all, t)
		return t
	}

	// Networks come last. Then a network interface seen in a brand new network never
	// looks like a stranger because its network was not on the list yet.
	for _, list := range []func(context.Context, API, addFunc) error{
		findMachines, findGateways, findNetworkParts, findPeerings, findStorage, findAnalyses, findNetworks,
	} {
		if err := list(ctx, client, add); err != nil {
			return nil, err
		}
	}

	networks, peerings := map[string]*thing{}, map[string]*thing{}
	for _, t := range all {
		t.ours = t.project == "no-way-out"
		switch {
		case t.Type == "vpc" && t.ours:
			networks[t.ID] = t
		case t.Type == "vpc-peering-connection" && t.ours && t.Layer == "lab":
			peerings[t.ID] = t
		}
	}

	var chosen []thing
	for _, t := range all {
		// AWS puts untagged things in our networks, such as the network card of a
		// machine. They count as part of the network. A project tag with another
		// value means that somebody else owns it.
		if network := networks[t.vpc]; network != nil && t.project == "" {
			t.ours, t.Layer, t.LabID = true, network.Layer, network.LabID
		}
		if !t.ours {
			t.Layer, t.LabID = "", "" // others may use these tag names too
		}
		if t.Type == "route" {
			// Every other route goes together with its network. The hub stays, so there each
			// one counts. A route has no tags: it belongs to the lab of its peering, also if
			// that is gone already. Without a lab it is the hub's.
			if t.Layer != "hub" {
				continue
			}
			if peering := peerings[t.peering]; peering != nil {
				t.Layer, t.LabID = "lab", peering.LabID
			}
		}
		if !t.gone && want(*t) {
			chosen = append(chosen, *t)
		}
	}
	return chosen, nil
}

type addFunc func(kind string, id, vpc *string, tags []types.Tag) *thing

func findMachines(ctx context.Context, client API, add addFunc) error {
	err := pages(ctx, ec2.NewDescribeInstancesPaginator(client, &ec2.DescribeInstancesInput{}),
		func(page *ec2.DescribeInstancesOutput) {
			for _, reservation := range page.Reservations {
				for _, i := range reservation.Instances {
					// AWS keeps showing a deleted machine for about an hour
					if i.State != nil && i.State.Name == types.InstanceStateNameTerminated {
						continue
					}
					t := add("instance", i.InstanceId, i.VpcId, i.Tags)
					t.busy = i.State != nil && i.State.Name == types.InstanceStateNameShuttingDown
					// A machine that is stopped keeps its launch time, and a start sets a new one
					if i.State != nil && i.State.Name == types.InstanceStateNameRunning {
						t.RunningSince = aws.ToTime(i.LaunchTime)
					}
				}
			}
		})
	if err != nil {
		return err
	}
	return pages(ctx, ec2.NewDescribeInstanceConnectEndpointsPaginator(client, &ec2.DescribeInstanceConnectEndpointsInput{}),
		func(page *ec2.DescribeInstanceConnectEndpointsOutput) {
			for _, e := range page.InstanceConnectEndpoints {
				if e.State == types.Ec2InstanceConnectEndpointStateDeleteComplete {
					continue
				}
				t := add("instance-connect-endpoint", e.InstanceConnectEndpointId, e.VpcId, e.Tags)
				t.busy = e.State == types.Ec2InstanceConnectEndpointStateDeleteInProgress
			}
		})
}

// Only some planted leaks have an internet gateway. A lab never has a NAT gateway, elastic
// address or VPC endpoint, and our role cannot make one. Those three cost money while idle,
// so the hourly check must still see them.
func findGateways(ctx context.Context, client API, add addFunc) error {
	err := pages(ctx, ec2.NewDescribeInternetGatewaysPaginator(client, &ec2.DescribeInternetGatewaysInput{}),
		func(page *ec2.DescribeInternetGatewaysOutput) {
			for _, g := range page.InternetGateways {
				var vpc *string
				if len(g.Attachments) > 0 { // there is at most one
					vpc = g.Attachments[0].VpcId
				}
				add("internet-gateway", g.InternetGatewayId, vpc, g.Tags)
			}
		})
	if err != nil {
		return err
	}
	err = pages(ctx, ec2.NewDescribeNatGatewaysPaginator(client, &ec2.DescribeNatGatewaysInput{}),
		func(page *ec2.DescribeNatGatewaysOutput) {
			for _, g := range page.NatGateways {
				if g.State != types.NatGatewayStateDeleted {
					add("natgateway", g.NatGatewayId, g.VpcId, g.Tags)
				}
			}
		})
	if err != nil {
		return err
	}
	err = pages(ctx, ec2.NewDescribeVpcEndpointsPaginator(client, &ec2.DescribeVpcEndpointsInput{}),
		func(page *ec2.DescribeVpcEndpointsOutput) {
			for _, e := range page.VpcEndpoints {
				if e.State != types.StateDeleted {
					add("vpc-endpoint", e.VpcEndpointId, e.VpcId, e.Tags)
				}
			}
		})
	if err != nil {
		return err
	}
	addresses, err := client.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{}) // has no pages
	if err != nil {
		return incomplete(err)
	}
	for _, a := range addresses.Addresses {
		add("elastic-ip", a.AllocationId, nil, a.Tags)
	}
	return nil
}

func findNetworkParts(ctx context.Context, client API, add addFunc) error {
	err := pages(ctx, ec2.NewDescribeNetworkInterfacesPaginator(client, &ec2.DescribeNetworkInterfacesInput{}),
		func(page *ec2.DescribeNetworkInterfacesOutput) {
			for _, n := range page.NetworkInterfaces {
				t := add("network-interface", n.NetworkInterfaceId, n.VpcId, n.TagSet)
				t.madeByAWS = aws.ToBool(n.RequesterManaged)
				// Goes together with its machine or endpoint. Only a loose one is ours to delete.
				t.busy = t.madeByAWS || n.Status != types.NetworkInterfaceStatusAvailable
			}
		})
	if err != nil {
		return err
	}
	err = pages(ctx, ec2.NewDescribeSecurityGroupsPaginator(client, &ec2.DescribeSecurityGroupsInput{}),
		func(page *ec2.DescribeSecurityGroupsOutput) {
			for _, g := range page.SecurityGroups {
				// AWS makes this one with every network and deletes it with the network,
				// like the main route table below. No other group can have the name.
				if aws.ToString(g.GroupName) != "default" {
					add("security-group", g.GroupId, g.VpcId, g.Tags)
				}
			}
		})
	if err != nil {
		return err
	}
	err = pages(ctx, ec2.NewDescribeSubnetsPaginator(client, &ec2.DescribeSubnetsInput{}),
		func(page *ec2.DescribeSubnetsOutput) {
			for _, s := range page.Subnets {
				add("subnet", s.SubnetId, s.VpcId, s.Tags)
			}
		})
	if err != nil {
		return err
	}
	return pages(ctx, ec2.NewDescribeRouteTablesPaginator(client, &ec2.DescribeRouteTablesInput{}),
		func(page *ec2.DescribeRouteTablesOutput) {
			for _, table := range page.RouteTables {
				main := false
				for _, a := range table.Associations {
					main = main || aws.ToBool(a.Main)
				}
				if !main {
					add("route-table", table.RouteTableId, table.VpcId, table.Tags)
				}
				for _, r := range table.Routes {
					// AWS makes the local one, and it cannot be deleted
					if aws.ToString(r.GatewayId) != "local" {
						route := newHubRoute(table, r)
						add("route", aws.String(route.id()), table.VpcId, nil).peering = route.peering
					}
				}
			}
		})
}

// After the route tables. Then a route of a brand new lab never looks like it has none.
func findPeerings(ctx context.Context, client API, add addFunc) error {
	return pages(ctx, ec2.NewDescribeVpcPeeringConnectionsPaginator(client, &ec2.DescribeVpcPeeringConnectionsInput{}),
		func(page *ec2.DescribeVpcPeeringConnectionsOutput) {
			for _, p := range page.VpcPeeringConnections {
				var asker *string
				if p.RequesterVpcInfo != nil {
					asker = p.RequesterVpcInfo.VpcId
				}
				t := add("vpc-peering-connection", p.VpcPeeringConnectionId, asker, p.Tags)
				if p.Status == nil {
					continue
				}
				switch p.Status.Code {
				case types.VpcPeeringConnectionStateReasonCodeDeleting:
					t.busy = true
				// AWS shows these for hours, and they connect nothing
				case types.VpcPeeringConnectionStateReasonCodeDeleted, types.VpcPeeringConnectionStateReasonCodeFailed,
					types.VpcPeeringConnectionStateReasonCodeRejected, types.VpcPeeringConnectionStateReasonCodeExpired:
					t.gone = true
				}
			}
		})
}

func findStorage(ctx context.Context, client API, add addFunc) error {
	err := pages(ctx, ec2.NewDescribeVolumesPaginator(client, &ec2.DescribeVolumesInput{}),
		func(page *ec2.DescribeVolumesOutput) {
			for _, v := range page.Volumes {
				if v.State == types.VolumeStateDeleted {
					continue
				}
				t := add("volume", v.VolumeId, nil, v.Tags)
				t.busy = v.State == types.VolumeStateInUse || v.State == types.VolumeStateDeleting
			}
		})
	if err != nil {
		return err
	}
	// "self", or these two would list every public image in AWS
	err = pages(ctx, ec2.NewDescribeImagesPaginator(client, &ec2.DescribeImagesInput{Owners: []string{"self"}}),
		func(page *ec2.DescribeImagesOutput) {
			for _, i := range page.Images {
				add("image", i.ImageId, nil, i.Tags)
			}
		})
	if err != nil {
		return err
	}
	return pages(ctx, ec2.NewDescribeSnapshotsPaginator(client, &ec2.DescribeSnapshotsInput{OwnerIds: []string{"self"}}),
		func(page *ec2.DescribeSnapshotsOutput) {
			for _, s := range page.Snapshots {
				add("snapshot", s.SnapshotId, nil, s.Tags)
			}
		})
}

// What internal/analyzer leaves behind. Our role cannot make one without our tags, so one
// without them is somebody else's, or a ready-made one of AWS.
func findAnalyses(ctx context.Context, client API, add addFunc) error {
	err := pages(ctx, ec2.NewDescribeNetworkInsightsAccessScopeAnalysesPaginator(client, &ec2.DescribeNetworkInsightsAccessScopeAnalysesInput{}),
		func(page *ec2.DescribeNetworkInsightsAccessScopeAnalysesOutput) {
			for _, a := range page.NetworkInsightsAccessScopeAnalyses {
				add("network-insights-access-scope-analysis", a.NetworkInsightsAccessScopeAnalysisId, nil, a.Tags).harmless = true
			}
		})
	if err != nil {
		return err
	}
	return pages(ctx, ec2.NewDescribeNetworkInsightsAccessScopesPaginator(client, &ec2.DescribeNetworkInsightsAccessScopesInput{}),
		func(page *ec2.DescribeNetworkInsightsAccessScopesOutput) {
			for _, s := range page.NetworkInsightsAccessScopes {
				add("network-insights-access-scope", s.NetworkInsightsAccessScopeId, nil, s.Tags).harmless = true
			}
		})
}

func findNetworks(ctx context.Context, client API, add addFunc) error {
	err := pages(ctx, ec2.NewDescribeDhcpOptionsPaginator(client, &ec2.DescribeDhcpOptionsInput{}),
		func(page *ec2.DescribeDhcpOptionsOutput) {
			for _, d := range page.DhcpOptions {
				add("dhcp-options", d.DhcpOptionsId, nil, d.Tags)
			}
		})
	if err != nil {
		return err
	}
	return pages(ctx, ec2.NewDescribeVpcsPaginator(client, &ec2.DescribeVpcsInput{}),
		func(page *ec2.DescribeVpcsOutput) {
			for _, v := range page.Vpcs {
				add("vpc", v.VpcId, nil, v.Tags)
			}
		})
}

// pages reads every page of an answer. A missing page is an error, because half a
// list looks the same as "nothing left".
func pages[Page any](ctx context.Context, p interface {
	HasMorePages() bool
	NextPage(context.Context, ...func(*ec2.Options)) (Page, error)
}, use func(Page)) error {
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return incomplete(err)
		}
		use(page)
	}
	return nil
}

func incomplete(err error) error { return fmt.Errorf("cannot see everything in EC2: %w", err) }
