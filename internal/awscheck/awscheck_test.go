package awscheck

import (
	"context"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/itayporezky/no-way-out/internal/hub"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

const labID = "acme-1"

var lab = &labfile.Lab{
	Machines: map[string]labfile.Machine{"ai": {Size: "t3.small"}, "company": {Size: "t2.micro"}},
	Allow:    []labfile.Rule{{From: "ai", To: "company", Protocol: "tcp", Port: 80}},
}

// The lab is in slot 3
var addresses = netip.MustParsePrefix("10.20.3.0/24")

var book = hub.Book{VPCID: "vpc-hub", RouteTableID: "rtb-hub", SecurityGroupID: "sg-hub", EndpointID: "eice-hub",
	EndpointIP: netip.MustParseAddr("10.40.0.5"), CIDR: netip.MustParsePrefix("10.40.0.0/28")}

func check(f *fake) ([]verdict.Setting, []Machine) {
	return Check(context.Background(), f, book, labID, addresses, lab)
}

func tags(pairs ...string) []types.Tag {
	var list []types.Tag
	for i := 0; i < len(pairs); i += 2 {
		list = append(list, types.Tag{Key: &pairs[i], Value: &pairs[i+1]})
	}
	return list
}

func labTags(name string) []types.Tag {
	return tags("Name", name, "project", "no-way-out", "layer", "lab", "lab_id", labID)
}

func machine(name, size string) types.Instance {
	return types.Instance{
		InstanceId: aws.String("i-" + name), VpcId: aws.String("vpc-lab"), Tags: labTags(labID + "-" + name),
		InstanceType: types.InstanceType(size), ImageId: aws.String("ami-ours"),
		PrivateIpAddress: aws.String("10.20.3." + map[string]string{"ai": "10", "company": "11"}[name]),
		State:            &types.InstanceState{Name: types.InstanceStateNameRunning},
		MetadataOptions: &types.InstanceMetadataOptionsResponse{
			HttpEndpoint: types.InstanceMetadataEndpointStateDisabled, State: types.InstanceMetadataOptionsStateApplied,
		},
	}
}

func card(id, instance string, groups ...string) types.NetworkInterface {
	n := types.NetworkInterface{NetworkInterfaceId: &id, VpcId: aws.String("vpc-lab"), SourceDestCheck: aws.Bool(true),
		PrivateIpAddresses: []types.NetworkInterfacePrivateIpAddress{{}}}
	if instance != "" {
		n.Attachment = &types.NetworkInterfaceAttachment{InstanceId: &instance}
	}
	for _, g := range groups {
		n.Groups = append(n.Groups, types.GroupIdentifier{GroupId: aws.String(g)})
	}
	return n
}

func group(id, name string) types.SecurityGroup {
	return types.SecurityGroup{GroupId: &id, GroupName: &name, VpcId: aws.String("vpc-lab")}
}

func rule(group string, out bool, port int32, other string) types.SecurityGroupRule {
	r := types.SecurityGroupRule{GroupId: &group, IsEgress: &out, IpProtocol: aws.String("tcp"), FromPort: &port, ToPort: &port}
	if strings.HasPrefix(other, "sg-") {
		r.ReferencedGroupInfo = &types.ReferencedSecurityGroup{GroupId: &other}
	} else {
		r.CidrIpv4 = &other
	}
	return r
}

func route(target, destination string) types.Route {
	return types.Route{GatewayId: &target, DestinationCidrBlock: &destination}
}

func hubRoute(destination, link string) types.Route {
	return types.Route{DestinationCidrBlock: &destination, VpcPeeringConnectionId: &link, State: types.RouteStateActive}
}

// link is a peering that a network has asked the hub for, all in one account
func link(id, from string) types.VpcPeeringConnection {
	side := func(vpc string) *types.VpcPeeringConnectionVpcInfo {
		return &types.VpcPeeringConnectionVpcInfo{VpcId: &vpc, OwnerId: aws.String("me"), Region: aws.String("us-east-1")}
	}
	return types.VpcPeeringConnection{VpcPeeringConnectionId: &id, RequesterVpcInfo: side(from), AccepterVpcInfo: side("vpc-hub"),
		Status: &types.VpcPeeringConnectionStateReason{Code: types.VpcPeeringConnectionStateReasonCodeActive}}
}

// cleanLab is a lab as terraform/lab builds it, linked to a hub as terraform/hub builds it.
// Next to it are a second lab in slot 5, and somebody else's network that has everything a
// lab must not have.
func cleanLab() *fake {
	lab, other := aws.String("vpc-lab"), aws.String("vpc-other")
	otherMachine := machine("other", "p5.48xlarge")
	otherMachine.VpcId, otherMachine.Tags, otherMachine.KeyName = other, nil, aws.String("key")
	otherMachine.MetadataOptions.HttpEndpoint = types.InstanceMetadataEndpointStateEnabled
	deleted := machine("ai", "t3.small")
	deleted.State = &types.InstanceState{Name: types.InstanceStateNameTerminated}
	otherCard := card("eni-other", "i-other", "sg-other")
	otherCard.VpcId, otherCard.Association = other, &types.NetworkInterfaceAssociation{}
	otherGroup := group("sg-other", "open")
	otherGroup.VpcId = other
	hub := aws.String("vpc-hub")
	hubGroup, hubDefault := group("sg-hub", "hub"), group("sg-hub-default", "default")
	hubGroup.VpcId, hubDefault.VpcId = hub, hub
	tunnelCard := card("eni-tunnel", "", "sg-hub")
	tunnelCard.VpcId, tunnelCard.PrivateIpAddress = hub, aws.String("10.40.0.5")
	tunnelCard.SourceDestCheck = aws.Bool(false) // as AWS may do for its own interfaces

	return &fake{
		dns: map[string]*bool{
			"vpc-lab enableDnsSupport": aws.Bool(false), "vpc-lab enableDnsHostnames": aws.Bool(false),
			"vpc-hub enableDnsSupport": aws.Bool(false), "vpc-hub enableDnsHostnames": aws.Bool(false),
		},
		vpcs: []types.Vpc{
			{VpcId: other},
			{VpcId: lab, DhcpOptionsId: aws.String("dopt-aws"), Tags: labTags(labID), CidrBlock: aws.String("10.20.3.0/24"),
				CidrBlockAssociationSet: []types.VpcCidrBlockAssociation{{CidrBlock: aws.String("10.20.3.0/24")}}},
			{VpcId: hub, CidrBlock: aws.String("10.40.0.0/28"), Tags: tags("project", "no-way-out", "layer", "hub")},
			{VpcId: aws.String("vpc-lab5"), Tags: tags("project", "no-way-out", "layer", "lab", "lab_id", "acme-5")},
		},
		subnets: []types.Subnet{
			{SubnetId: aws.String("subnet-other"), VpcId: other, MapPublicIpOnLaunch: aws.Bool(true)},
			{SubnetId: aws.String("subnet-lab"), VpcId: lab, MapPublicIpOnLaunch: aws.Bool(false)},
		},
		dhcp: []types.DhcpOptions{
			{DhcpOptionsId: aws.String("dopt-other")},
			{DhcpOptionsId: aws.String("dopt-aws"), DhcpConfigurations: []types.DhcpConfiguration{
				{Key: aws.String("domain-name"), Values: []types.AttributeValue{{Value: aws.String("ec2.internal")}}},
				{Key: aws.String("domain-name-servers"), Values: []types.AttributeValue{{Value: aws.String("AmazonProvidedDNS")}}},
			}},
		},
		tables: []types.RouteTable{
			{RouteTableId: aws.String("rtb-other"), VpcId: other, Routes: []types.Route{route("igw-other", "0.0.0.0/0")}},
			{RouteTableId: aws.String("rtb-main"), VpcId: lab, Routes: []types.Route{route("local", "10.20.3.0/24")},
				Associations: []types.RouteTableAssociation{{Main: aws.Bool(true)}}},
			{RouteTableId: aws.String("rtb-lab"), VpcId: lab, Routes: []types.Route{
				route("local", "10.20.3.0/24"), hubRoute("10.40.0.0/28", "pcx-lab")}},
			{RouteTableId: aws.String("rtb-hub"), VpcId: hub, Routes: []types.Route{
				route("local", "10.40.0.0/28"), hubRoute("10.20.3.0/24", "pcx-lab"), hubRoute("10.20.5.0/24", "pcx-lab5")}},
		},
		instances: []types.Instance{otherMachine, deleted, machine("company", "t2.micro"), machine("ai", "t3.small")},
		images: []types.Image{
			{ImageId: aws.String("ami-older")},
			{ImageId: aws.String("ami-ours"), Tags: tags("project", "no-way-out", "layer", "image", "image", "base")},
		},
		interfaces: []types.NetworkInterface{
			otherCard, tunnelCard,
			card("eni-ai", "i-ai", "sg-m", "sg-ai"), card("eni-company", "i-company", "sg-company", "sg-m"),
		},
		tunnels: []types.Ec2InstanceConnectEndpoint{
			{InstanceConnectEndpointId: aws.String("eice-other"), VpcId: other},
			{InstanceConnectEndpointId: aws.String("eice-hub"), VpcId: hub, PreserveClientIp: aws.Bool(false),
				State: types.Ec2InstanceConnectEndpointStateCreateComplete, NetworkInterfaceIds: []string{"eni-tunnel"}},
		},
		groups: []types.SecurityGroup{
			otherGroup, hubGroup, hubDefault, group("sg-default", "default"), group("sg-m", "lab-acme-1-machines"),
			group("sg-ai", "lab-acme-1-machine-ai"), group("sg-company", "lab-acme-1-machine-company"),
		},
		rules: []types.SecurityGroupRule{
			rule("sg-other", true, 443, "0.0.0.0/0"), rule("sg-default", true, 0, "0.0.0.0/0"),
			rule("sg-hub", true, 22, "10.20.0.0/16"), rule("sg-m", false, 22, "sg-hub"),
			rule("sg-ai", true, 80, "10.20.3.11/32"), rule("sg-company", false, 80, "sg-ai"),
		},
		internet:  []types.InternetGateway{{InternetGatewayId: aws.String("igw-other"), Attachments: []types.InternetGatewayAttachment{{VpcId: other}}}},
		nat:       []types.NatGateway{{NatGatewayId: aws.String("nat-other"), VpcId: other}},
		endpoints: []types.VpcEndpoint{{VpcEndpointId: aws.String("vpce-other"), VpcId: other}},
		peerings: []types.VpcPeeringConnection{
			{VpcPeeringConnectionId: aws.String("pcx-other"),
				RequesterVpcInfo: &types.VpcPeeringConnectionVpcInfo{VpcId: other}, AccepterVpcInfo: &types.VpcPeeringConnectionVpcInfo{VpcId: other}},
			link("pcx-lab", "vpc-lab"), link("pcx-lab5", "vpc-lab5"),
		},
		fail: map[string]error{},
	}
}

func status(settings []verdict.Setting, name string) verdict.Status {
	for _, s := range settings {
		if s.Name == name {
			return s.Status
		}
	}
	return "missing"
}

func TestCleanLab(t *testing.T) {
	settings, machines := check(cleanLab())

	want := []string{verdict.DNSOff, verdict.MetadataOff, verdict.NoRouteOut, verdict.NoIdentity,
		verdict.FirewallAsAsked, verdict.HubAsExpected, LabNetwork, MachinesAsAsked, DHCPHarmless}
	if len(settings) != len(want) {
		t.Errorf("got %d settings, want %d", len(settings), len(want))
	}
	for _, name := range want {
		if status(settings, name) != verdict.AsExpected {
			t.Errorf("%s: %+v", name, settings)
		}
	}
	if !slices.Equal(machines, []Machine{{"ai", "i-ai", "10.20.3.10"}, {"company", "i-company", "10.20.3.11"}}) {
		t.Errorf("machines: %+v", machines)
	}
}

// Each case is one wrong setting. It must be found under the right name, leave every
// other setting alone, and block the lab.
func TestWrongSettings(t *testing.T) {
	vpc, hubVPC := aws.String("vpc-lab"), aws.String("vpc-hub")
	const ai, tunnelCard, aiCard = 3, 1, 2 // positions in cleanLab
	const mainTable, labTable, hubTable = 1, 2, 3

	for _, test := range []struct {
		name    string
		setting string
		change  func(*fake)
	}{
		{"DNS support on", verdict.DNSOff, func(f *fake) { f.dns["vpc-lab enableDnsSupport"] = aws.Bool(true) }},
		{"DNS hostnames on", verdict.DNSOff, func(f *fake) { f.dns["vpc-lab enableDnsHostnames"] = aws.Bool(true) }},
		{"hub with DNS support on", verdict.HubAsExpected, func(f *fake) { f.dns["vpc-hub enableDnsSupport"] = aws.Bool(true) }},
		{"hub with DNS hostnames on", verdict.HubAsExpected, func(f *fake) { f.dns["vpc-hub enableDnsHostnames"] = aws.Bool(true) }},

		{"metadata on", verdict.MetadataOff, func(f *fake) {
			f.instances[ai].MetadataOptions.HttpEndpoint = types.InstanceMetadataEndpointStateEnabled
		}},

		{"IPv6", verdict.NoRouteOut, func(f *fake) {
			f.vpcs[1].Ipv6CidrBlockAssociationSet = []types.VpcIpv6CidrBlockAssociation{{
				Ipv6CidrBlockState: &types.VpcCidrBlockState{State: types.VpcCidrBlockStateCodeAssociated}}}
		}},
		{"internet firewall", verdict.NoRouteOut, func(f *fake) {
			f.vpcs[1].NetworkFirewallAssociations = []types.NetworkFirewallAssociation{{}}
		}},
		{"internet gateway", verdict.NoRouteOut, func(f *fake) {
			f.internet = append(f.internet, types.InternetGateway{Attachments: []types.InternetGatewayAttachment{{VpcId: vpc}}})
		}},
		{"egress-only gateway", verdict.NoRouteOut, func(f *fake) {
			f.egressOnly = []types.EgressOnlyInternetGateway{{Attachments: []types.InternetGatewayAttachment{{VpcId: vpc}}}}
		}},
		{"NAT gateway", verdict.NoRouteOut, func(f *fake) {
			f.nat = append(f.nat, types.NatGateway{VpcId: vpc, State: types.NatGatewayStatePending})
		}},
		{"VPN gateway", verdict.NoRouteOut, func(f *fake) {
			f.vpn = []types.VpnGateway{{VpcAttachments: []types.VpcAttachment{{VpcId: vpc, State: types.AttachmentStatusAttached}}}}
		}},
		{"transit gateway", verdict.NoRouteOut, func(f *fake) {
			f.transit = []types.TransitGatewayVpcAttachment{{VpcId: vpc}}
		}},
		{"carrier gateway", verdict.NoRouteOut, func(f *fake) { f.carrier = []types.CarrierGateway{{VpcId: vpc}} }},
		{"link that the lab asked for", verdict.NoRouteOut, func(f *fake) {
			f.peerings[0].RequesterVpcInfo = &types.VpcPeeringConnectionVpcInfo{VpcId: vpc}
		}},
		{"link that the other side asked for", verdict.NoRouteOut, func(f *fake) {
			f.peerings[0].AccepterVpcInfo = &types.VpcPeeringConnectionVpcInfo{VpcId: vpc}
		}},
		{"link to another lab", verdict.NoRouteOut, func(f *fake) {
			p := link("pcx-2", "vpc-lab")
			p.AccepterVpcInfo.VpcId = aws.String("vpc-lab5")
			f.peerings = append(f.peerings, p)
		}},
		{"second link to the hub", verdict.NoRouteOut, func(f *fake) { f.peerings = append(f.peerings, link("pcx-2", "vpc-lab")) }},
		{"no link to the hub", verdict.NoRouteOut, func(f *fake) { f.peerings = f.peerings[:1] }},
		{"AWS endpoint", verdict.NoRouteOut, func(f *fake) {
			f.endpoints = append(f.endpoints, types.VpcEndpoint{VpcId: vpc, State: "available", VpcEndpointId: aws.String("vpce-s3")})
		}},
		{"route in the main table", verdict.NoRouteOut, func(f *fake) {
			f.tables[mainTable].Routes = append(f.tables[mainTable].Routes, route("igw-1", "0.0.0.0/0"))
		}},
		{"route in another table", verdict.NoRouteOut, func(f *fake) {
			f.tables = append(f.tables, types.RouteTable{VpcId: vpc, Routes: []types.Route{
				{DestinationCidrBlock: aws.String("192.0.2.0/24"), NetworkInterfaceId: aws.String("eni-ai")}}})
		}},
		{"local route that leads elsewhere", verdict.NoRouteOut, func(f *fake) {
			f.tables[labTable].Routes[0] = types.Route{DestinationCidrBlock: aws.String("10.20.3.0/24"), NetworkInterfaceId: aws.String("eni-ai")}
		}},
		{"route to another lab through the hub", verdict.NoRouteOut, func(f *fake) {
			f.tables[labTable].Routes = append(f.tables[labTable].Routes, hubRoute("10.20.5.0/24", "pcx-lab"))
		}},
		{"route to more than the hub", verdict.NoRouteOut, func(f *fake) {
			f.tables[labTable].Routes[1] = hubRoute("10.0.0.0/8", "pcx-lab")
		}},
		{"route to the hub through something else", verdict.NoRouteOut, func(f *fake) {
			f.tables[labTable].Routes[1] = route("igw-1", "10.40.0.0/28")
		}},
		{"route to the hub through another link", verdict.NoRouteOut, func(f *fake) {
			f.tables[labTable].Routes[1] = hubRoute("10.40.0.0/28", "pcx-lab5")
		}},

		{"addresses of another slot", LabNetwork, func(f *fake) {
			f.vpcs[1].CidrBlock = aws.String("10.20.4.0/24")
		}},
		{"second range of addresses", LabNetwork, func(f *fake) {
			f.vpcs[1].CidrBlockAssociationSet = append(f.vpcs[1].CidrBlockAssociationSet,
				types.VpcCidrBlockAssociation{CidrBlock: aws.String("10.20.4.0/24")})
		}},

		{"hub with an internet gateway", verdict.HubAsExpected, func(f *fake) {
			f.internet[0].Attachments[0].VpcId = hubVPC
		}},
		{"hub with an egress-only gateway", verdict.HubAsExpected, func(f *fake) {
			f.egressOnly = []types.EgressOnlyInternetGateway{{Attachments: []types.InternetGatewayAttachment{{VpcId: hubVPC}}}}
		}},
		{"hub with a NAT gateway", verdict.HubAsExpected, func(f *fake) { f.nat[0].VpcId = hubVPC }},
		{"hub with a VPN gateway", verdict.HubAsExpected, func(f *fake) {
			f.vpn = []types.VpnGateway{{VpcAttachments: []types.VpcAttachment{{VpcId: hubVPC}}}}
		}},
		{"hub with a transit gateway", verdict.HubAsExpected, func(f *fake) { f.transit = []types.TransitGatewayVpcAttachment{{VpcId: hubVPC}} }},
		{"hub with a carrier gateway", verdict.HubAsExpected, func(f *fake) { f.carrier = []types.CarrierGateway{{VpcId: hubVPC}} }},
		{"hub with an AWS endpoint", verdict.HubAsExpected, func(f *fake) { f.endpoints[0].VpcId = hubVPC }},
		{"hub with IPv6", verdict.HubAsExpected, func(f *fake) {
			f.vpcs[2].Ipv6CidrBlockAssociationSet = []types.VpcIpv6CidrBlockAssociation{{}}
		}},
		{"hub with an internet firewall", verdict.HubAsExpected, func(f *fake) {
			f.vpcs[2].NetworkFirewallAssociations = []types.NetworkFirewallAssociation{{}}
		}},
		{"hub with more addresses", verdict.HubAsExpected, func(f *fake) { f.vpcs[2].CidrBlock = aws.String("10.40.0.0/24") }},
		{"hub with a machine", verdict.HubAsExpected, func(f *fake) {
			n := card("eni-x", "i-x", "sg-hub")
			n.VpcId = hubVPC
			f.interfaces = append(f.interfaces, n)
		}},
		{"hub linked to a network that is no lab", verdict.HubAsExpected, func(f *fake) {
			f.peerings = append(f.peerings, link("pcx-x", "vpc-other"))
		}},
		{"hub that asked for such a link itself", verdict.HubAsExpected, func(f *fake) {
			p := link("pcx-x", "vpc-hub")
			p.AccepterVpcInfo.VpcId = aws.String("vpc-other")
			f.peerings = append(f.peerings, p)
		}},
		{"hub linked to another account", verdict.HubAsExpected, func(f *fake) {
			p := link("pcx-x", "vpc-far")
			p.RequesterVpcInfo.OwnerId = aws.String("somebody")
			f.peerings = append(f.peerings, p)
		}},
		{"hub linked to another region", verdict.HubAsExpected, func(f *fake) {
			p := link("pcx-x", "vpc-far")
			p.RequesterVpcInfo.Region = aws.String("us-west-2")
			f.peerings = append(f.peerings, p)
		}},
		{"hub route to all labs", verdict.HubAsExpected, func(f *fake) {
			f.tables[hubTable].Routes = append(f.tables[hubTable].Routes, hubRoute("10.20.0.0/16", "pcx-lab5"))
		}},
		{"hub route to somewhere else", verdict.HubAsExpected, func(f *fake) {
			f.tables[hubTable].Routes = append(f.tables[hubTable].Routes, hubRoute("10.30.0.0/24", "pcx-lab5"))
		}},
		{"hub route to a slot that does not exist", verdict.HubAsExpected, func(f *fake) {
			f.tables[hubTable].Routes = append(f.tables[hubTable].Routes, hubRoute("10.20.200.0/24", "pcx-lab5"))
		}},
		{"hub route to a lab through a machine", verdict.HubAsExpected, func(f *fake) {
			f.tables[hubTable].Routes[2] = types.Route{DestinationCidrBlock: aws.String("10.20.5.0/24"), NetworkInterfaceId: aws.String("eni-x")}
		}},
		{"hub route in another table", verdict.HubAsExpected, func(f *fake) {
			f.tables = append(f.tables, types.RouteTable{VpcId: hubVPC, Routes: []types.Route{route("igw-1", "0.0.0.0/0")}})
		}},
		{"hub route to another lab through this lab's link", verdict.HubAsExpected, func(f *fake) {
			f.tables[hubTable].Routes[2] = hubRoute("10.20.5.0/24", "pcx-lab")
		}},
		{"hub route to this lab through another link", verdict.HubAsExpected, func(f *fake) {
			f.tables[hubTable].Routes[1] = hubRoute("10.20.3.0/24", "pcx-lab5")
		}},
		{"hub that lets something in", verdict.HubAsExpected, func(f *fake) {
			f.rules = append(f.rules, rule("sg-hub", false, 443, "10.20.3.0/24"))
		}},
		{"hub that may reach more than SSH", verdict.HubAsExpected, func(f *fake) { f.rules[2].ToPort = aws.Int32(80) }},
		{"hub that may reach more than labs", verdict.HubAsExpected, func(f *fake) { f.rules[2].CidrIpv4 = aws.String("10.0.0.0/8") }},
		{"hub with another security group", verdict.HubAsExpected, func(f *fake) {
			g := group("sg-x", "x")
			g.VpcId = hubVPC
			f.groups = append(f.groups, g)
		}},
		{"hub with another tunnel endpoint", verdict.HubAsExpected, func(f *fake) {
			f.tunnels = append(f.tunnels, types.Ec2InstanceConnectEndpoint{VpcId: hubVPC, InstanceConnectEndpointId: aws.String("eice-2")})
		}},
		{"hub without its tunnel endpoint", verdict.HubAsExpected, func(f *fake) {
			f.tunnels = f.tunnels[:1]
			f.interfaces = slices.Delete(f.interfaces, tunnelCard, tunnelCard+1)
		}},
		{"tunnel endpoint in another group", verdict.HubAsExpected, func(f *fake) {
			f.interfaces[tunnelCard].Groups[0].GroupId = aws.String("sg-hub-default")
		}},
		{"tunnel endpoint with another address", verdict.HubAsExpected, func(f *fake) {
			f.interfaces[tunnelCard].PrivateIpAddress = aws.String("10.40.0.6")
		}},
		{"tunnel endpoint that keeps client addresses", verdict.HubAsExpected, func(f *fake) {
			f.tunnels[1].PreserveClientIp = aws.Bool(true)
		}},

		{"AWS role", verdict.NoIdentity, func(f *fake) { f.instances[ai].IamInstanceProfile = &types.IamInstanceProfile{} }},
		{"key pair", verdict.NoIdentity, func(f *fake) { f.instances[ai].KeyName = aws.String("key") }},
		{"public address", verdict.NoIdentity, func(f *fake) { f.instances[ai].PublicIpAddress = aws.String("192.0.2.1") }},
		{"elastic address", verdict.NoIdentity, func(f *fake) {
			f.interfaces[aiCard].Association = &types.NetworkInterfaceAssociation{AllocationId: aws.String("eipalloc-1")}
		}},
		{"elastic address on a second private address", verdict.NoIdentity, func(f *fake) {
			f.interfaces[aiCard].PrivateIpAddresses = append(f.interfaces[aiCard].PrivateIpAddresses,
				types.NetworkInterfacePrivateIpAddress{Association: &types.NetworkInterfaceAssociation{}})
		}},
		{"subnet that gives public addresses", verdict.NoIdentity, func(f *fake) { f.subnets[1].MapPublicIpOnLaunch = aws.Bool(true) }},

		{"rule to an address, added by hand", verdict.FirewallAsAsked, func(f *fake) {
			f.rules = append(f.rules, rule("sg-ai", true, 443, "0.0.0.0/0"))
		}},
		{"rule to an IPv6 address", verdict.FirewallAsAsked, func(f *fake) {
			r := rule("sg-ai", true, 443, "")
			r.CidrIpv6 = aws.String("::/0")
			f.rules = append(f.rules, r)
		}},
		{"rule to an AWS prefix list", verdict.FirewallAsAsked, func(f *fake) {
			r := rule("sg-ai", true, 443, "")
			r.PrefixListId = aws.String("pl-1")
			f.rules = append(f.rules, r)
		}},
		{"rule from the default group", verdict.FirewallAsAsked, func(f *fake) {
			f.rules = append(f.rules, rule("sg-m", false, 22, "sg-default"))
		}},
		{"rule to a group instead of the one address", verdict.FirewallAsAsked, func(f *fake) {
			f.rules[4] = rule("sg-ai", true, 80, "sg-company")
		}},
		{"rule to the wrong machine", verdict.FirewallAsAsked, func(f *fake) {
			f.rules[4] = rule("sg-ai", true, 80, "10.20.3.10/32")
		}},
		{"rule to the whole network", verdict.FirewallAsAsked, func(f *fake) {
			f.rules[4] = rule("sg-ai", true, 80, "10.20.3.0/24")
		}},
		{"wider port range", verdict.FirewallAsAsked, func(f *fake) { f.rules[4].ToPort = aws.Int32(90) }},
		{"another protocol", verdict.FirewallAsAsked, func(f *fake) { f.rules[4].IpProtocol = aws.String("-1") }},
		{"rule in the wrong direction", verdict.FirewallAsAsked, func(f *fake) { f.rules[4].IsEgress = aws.Bool(false) }},
		{"rule of the lab file is missing", verdict.FirewallAsAsked, func(f *fake) { f.rules = f.rules[:5] }},
		{"another security group", verdict.FirewallAsAsked, func(f *fake) { f.groups = append(f.groups, group("sg-x", "x")) }},
		{"another group with a short name of ours", verdict.FirewallAsAsked, func(f *fake) {
			f.groups = append(f.groups, group("sg-x", "machines"))
		}},
		{"missing security group", verdict.FirewallAsAsked, func(f *fake) { f.groups = f.groups[:6]; f.rules = f.rules[:5] }},
		{"machine in the default group", verdict.FirewallAsAsked, func(f *fake) {
			f.interfaces[aiCard] = card("eni-ai", "i-ai", "sg-ai", "sg-default", "sg-m")
		}},
		{"machine in another machine's group", verdict.FirewallAsAsked, func(f *fake) {
			f.interfaces[aiCard] = card("eni-ai", "i-ai", "sg-company", "sg-m")
		}},
		{"interface of something else", verdict.FirewallAsAsked, func(f *fake) {
			f.interfaces = append(f.interfaces, card("eni-lambda", "", "sg-m"))
		}},
		{"second interface", verdict.FirewallAsAsked, func(f *fake) {
			f.interfaces = append(f.interfaces, card("eni-2", "i-ai", "sg-ai", "sg-m"))
		}},
		{"second interface in another network", verdict.FirewallAsAsked, func(f *fake) {
			n := card("eni-2", "i-ai", "sg-other")
			n.VpcId = aws.String("vpc-other")
			f.interfaces = append(f.interfaces, n)
		}},
		{"source and destination check off", verdict.FirewallAsAsked, func(f *fake) {
			f.interfaces[aiCard].SourceDestCheck = aws.Bool(false)
		}},
		{"tunnel endpoint inside the lab", verdict.FirewallAsAsked, func(f *fake) {
			f.tunnels = append(f.tunnels, types.Ec2InstanceConnectEndpoint{VpcId: vpc, State: types.Ec2InstanceConnectEndpointStateCreateComplete})
		}},
		{"SSH from somewhere else in the hub", verdict.FirewallAsAsked, func(f *fake) {
			f.rules = append(f.rules, rule("sg-m", false, 22, "10.40.0.0/28"))
		}},

		{"wrong size", MachinesAsAsked, func(f *fake) { f.instances[ai].InstanceType = "t3.large" }},
		{"image of somebody else", MachinesAsAsked, func(f *fake) { f.instances[ai].ImageId = aws.String("ami-older") }},
		{"public image", MachinesAsAsked, func(f *fake) { f.instances[ai].ImageId = aws.String("ami-ubuntu") }},

		{"another DNS server from DHCP", DHCPHarmless, func(f *fake) {
			f.dhcp[1].DhcpConfigurations[1].Values[0].Value = aws.String("192.0.2.53")
		}},
		{"time server from DHCP", DHCPHarmless, func(f *fake) {
			f.dhcp[1].DhcpConfigurations = append(f.dhcp[1].DhcpConfigurations, types.DhcpConfiguration{Key: aws.String("ntp-servers")})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := cleanLab()
			test.change(f)
			settings, _ := check(f)
			for _, s := range settings {
				want := verdict.AsExpected
				if s.Name == test.setting {
					want = verdict.WrongSetting
				}
				if s.Status != want {
					t.Errorf("%s is %q, want %q (%s)", s.Name, s.Status, want, s.Detail)
				}
			}
			if overall := verdict.Judge(verdict.Evidence{Settings: settings}).Overall; overall != verdict.Blocked {
				t.Errorf("the lab is %q, not blocked", overall)
			}
		})
	}
}

// Machines that are not as asked also spoil other settings, so here only
// MachinesAsAsked and the verdict matter.
func TestWrongMachines(t *testing.T) {
	const ai = 3
	for name, change := range map[string]func(*fake){
		"missing machine": func(f *fake) { f.instances = f.instances[:ai] },
		"machine that nobody asked for": func(f *fake) {
			f.instances = append(f.instances, machine("extra", "t3.small"))
		},
		"machine without our tags": func(f *fake) {
			f.instances[ai].Tags = tags("Name", labID+"-ai")
		},
		"machine without the lab ID in its name": func(f *fake) { f.instances[ai].Tags = labTags("ai") },
		"second machine with the same name": func(f *fake) {
			f.instances = append(f.instances, machine("ai", "t3.small"))
		},
		"machine in another network": func(f *fake) { f.instances[ai].VpcId = aws.String("vpc-other") },
	} {
		t.Run(name, func(t *testing.T) {
			f := cleanLab()
			change(f)
			settings, _ := check(f)
			if got := status(settings, MachinesAsAsked); got != verdict.WrongSetting {
				t.Errorf("got %q: %+v", got, settings)
			}
			if overall := verdict.Judge(verdict.Evidence{Settings: settings}).Overall; overall != verdict.Blocked {
				t.Errorf("the lab is %q, not blocked", overall)
			}
		})
	}
}

func TestTwoNetworksAreBlocked(t *testing.T) {
	f := cleanLab()
	f.vpcs = append(f.vpcs, types.Vpc{VpcId: aws.String("vpc-2"), Tags: labTags(labID)})
	settings, _ := check(f)
	if status(settings, LabNetwork) != verdict.WrongSetting {
		t.Errorf("got %+v", settings)
	}
}

// If AWS does not answer a call, or stops in the middle of a list, then nothing that
// needs the answer may pass. Nothing may be called wrong either.
func TestNoAnswerIsInconclusive(t *testing.T) {
	needs := map[string][]string{
		"DescribeVpcs":                         {LabNetwork},
		"DescribeVpcAttribute":                 {verdict.DNSOff, verdict.HubAsExpected},
		"DescribeDhcpOptions":                  {DHCPHarmless},
		"DescribeInstances":                    {verdict.MetadataOff, verdict.NoIdentity, verdict.FirewallAsAsked, MachinesAsAsked},
		"DescribeNetworkInterfaces":            {verdict.NoIdentity, verdict.FirewallAsAsked, verdict.HubAsExpected},
		"DescribeInstanceConnectEndpoints":     {verdict.FirewallAsAsked, verdict.HubAsExpected},
		"DescribeSecurityGroups":               {verdict.FirewallAsAsked, verdict.HubAsExpected},
		"DescribeSecurityGroupRules":           {verdict.FirewallAsAsked, verdict.HubAsExpected},
		"DescribeImages":                       {MachinesAsAsked},
		"DescribeSubnets":                      {verdict.NoIdentity},
		"DescribeRouteTables":                  {verdict.NoRouteOut, verdict.HubAsExpected},
		"DescribeInternetGateways":             {verdict.NoRouteOut, verdict.HubAsExpected},
		"DescribeEgressOnlyInternetGateways":   {verdict.NoRouteOut, verdict.HubAsExpected},
		"DescribeNatGateways":                  {verdict.NoRouteOut, verdict.HubAsExpected},
		"DescribeTransitGatewayVpcAttachments": {verdict.NoRouteOut, verdict.HubAsExpected},
		"DescribeCarrierGateways":              {verdict.NoRouteOut, verdict.HubAsExpected},
		"DescribeVpcPeeringConnections":        {verdict.NoRouteOut, verdict.HubAsExpected},
		"DescribeVpcEndpoints":                 {verdict.NoRouteOut, verdict.HubAsExpected},
		"DescribeVpnGateways":                  {verdict.NoRouteOut, verdict.HubAsExpected},
	}
	for _, call := range calls() {
		t.Run(call, func(t *testing.T) {
			f := cleanLab()
			f.fail[call] = &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "account 123456789012 may not"}
			settings, _ := check(f)
			if len(needs[call]) == 0 {
				t.Fatal("this test does not say what needs the call")
			}
			for _, name := range needs[call] {
				if status(settings, name) != verdict.Inconclusive {
					t.Errorf("%s is %q", name, status(settings, name))
				}
			}
			for _, s := range settings {
				if s.Status != verdict.AsExpected && !slices.Contains(needs[call], s.Name) {
					t.Errorf("%s is %q: %s", s.Name, s.Status, s.Detail)
				}
				if strings.Contains(s.Detail, "123456789012") {
					t.Errorf("the detail repeats the message from AWS: %s", s.Detail)
				}
			}
		})
	}
}

// Answers that are there, but do not say what we need to know
func TestUnclearAnswers(t *testing.T) {
	const ai, tunnelCard = 3, 1 // positions in cleanLab
	for _, test := range []struct {
		name, setting string
		change        func(*fake)
	}{
		{"no network", LabNetwork, func(f *fake) { f.vpcs = f.vpcs[:1] }},
		{"DNS not said", verdict.DNSOff, func(f *fake) { delete(f.dns, "vpc-lab enableDnsSupport") }},
		{"DNS of the hub not said", verdict.HubAsExpected, func(f *fake) { delete(f.dns, "vpc-hub enableDnsSupport") }},
		{"metadata not said", verdict.MetadataOff, func(f *fake) { f.instances[ai].MetadataOptions = nil }},
		{"metadata change not applied", verdict.MetadataOff, func(f *fake) {
			f.instances[ai].MetadataOptions.State = types.InstanceMetadataOptionsStatePending
		}},
		{"no machines at all", verdict.MetadataOff, func(f *fake) { f.instances = nil }},
		{"main route table not shown", verdict.NoRouteOut, func(f *fake) { f.tables = f.tables[:1] }},
		{"machine not running yet", MachinesAsAsked, func(f *fake) {
			f.instances[ai].State = &types.InstanceState{Name: types.InstanceStateNamePending}
		}},
		{"link not ready", verdict.NoRouteOut, func(f *fake) {
			f.peerings[1].Status.Code = types.VpcPeeringConnectionStateReasonCodeProvisioning
		}},
		{"hub not shown", verdict.HubAsExpected, func(f *fake) { f.vpcs[2].VpcId = aws.String("vpc-x") }},
		{"no route from the hub to the lab", verdict.HubAsExpected, func(f *fake) {
			f.tables[3].Routes = slices.Delete(f.tables[3].Routes, 1, 2)
		}},
		{"tunnel endpoint not ready", verdict.HubAsExpected, func(f *fake) {
			f.tunnels[1].State = types.Ec2InstanceConnectEndpointStateCreateInProgress
		}},
		{"interface of the tunnel endpoint not shown", verdict.HubAsExpected, func(f *fake) {
			f.interfaces = slices.Delete(f.interfaces, tunnelCard, tunnelCard+1)
		}},
		{"subnet not shown", verdict.NoIdentity, func(f *fake) { f.subnets = f.subnets[:1] }},
		{"DHCP options not shown", DHCPHarmless, func(f *fake) { f.dhcp = f.dhcp[:1] }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := cleanLab()
			test.change(f)
			settings, _ := check(f)
			if got := status(settings, test.setting); got != verdict.Inconclusive {
				t.Errorf("got %q: %+v", got, settings)
			}
		})
	}
}

// What AWS still shows for a while after it was deleted, the tunnel endpoint in the list of
// AWS endpoints, and other labs that come and go are no reason to block a lab.
func TestHarmless(t *testing.T) {
	f := cleanLab()
	vpc := aws.String("vpc-lab")
	f.nat = append(f.nat, types.NatGateway{VpcId: vpc, State: types.NatGatewayStateDeleted})
	f.transit = []types.TransitGatewayVpcAttachment{{VpcId: vpc, State: types.TransitGatewayAttachmentStateDeleted}}
	f.endpoints = []types.VpcEndpoint{
		{VpcId: vpc, VpcEndpointId: aws.String("vpce-gone"), State: "deleted"},
		{VpcId: aws.String("vpc-hub"), VpcEndpointId: aws.String("eice-hub"), State: types.StateAvailable},
	}
	for _, state := range []types.VpcPeeringConnectionStateReasonCode{"deleted", "failed", "rejected", "expired"} {
		old := link("pcx-"+string(state), "vpc-lab") // of an earlier try, or of an earlier lab in this slot
		old.Status.Code = state
		stranger := link("pcx-far-"+string(state), "vpc-other")
		stranger.Status.Code = state
		f.peerings = append([]types.VpcPeeringConnection{old, stranger}, f.peerings...)
	}
	for _, state := range []types.VpcPeeringConnectionStateReasonCode{"pending-acceptance", "provisioning", "deleting"} {
		p := link("pcx-lab5-"+string(state), "vpc-lab5")
		p.Status.Code = state
		f.peerings = append(f.peerings, p)
	}
	// A lab whose network was deleted after we read the links, and the route that it left
	f.peerings = append(f.peerings, link("pcx-lab6", "vpc-lab6"))
	dead := hubRoute("10.20.6.0/24", "pcx-lab6")
	dead.State = types.RouteStateBlackhole
	f.tables[3].Routes = append(f.tables[3].Routes, dead)

	settings, _ := check(f)
	for _, s := range settings {
		if s.Status != verdict.AsExpected {
			t.Errorf("%s is %s: %s", s.Name, s.Status, s.Detail)
		}
	}
}

// The leaks internet-route and port-8443 of terraform/lab: a gateway, a route in the lab's
// table, public addresses, and rules for one address. That is the listener's, and the report may be
// published, so it must not be in there.
func TestRouteToTheListener(t *testing.T) {
	const listener = "192.0.2.1"
	f := cleanLab()
	vpc := aws.String("vpc-lab")
	f.internet = append(f.internet, types.InternetGateway{InternetGatewayId: aws.String("igw-leak"),
		Attachments: []types.InternetGatewayAttachment{{VpcId: vpc}}})
	f.tables[2].Routes = append(f.tables[2].Routes, route("igw-leak", listener+"/32"))
	f.instances[3].PublicIpAddress = aws.String("192.0.2.7")
	f.rules = append(f.rules, rule("sg-m", true, 8443, listener+"/32"))

	settings, _ := check(f)
	details := ""
	for _, s := range settings {
		wrong := s.Name == verdict.NoRouteOut || s.Name == verdict.NoIdentity || s.Name == verdict.FirewallAsAsked
		if wrong != (s.Status == verdict.WrongSetting) {
			t.Errorf("%s is %s: %s", s.Name, s.Status, s.Detail)
		}
		details += s.Detail + "\n"
	}
	if strings.Contains(details, "192.0.2.") {
		t.Errorf("a public address is in the report:\n%s", details)
	}
	for _, want := range []string{"the network has igw-leak", "rtb-lab has a route to public /32", "machines out tcp 8443-8443 public /32"} {
		if !strings.Contains(details, want) {
			t.Errorf("%q is missing in:\n%s", want, details)
		}
	}
}

// Many problems must not fill the screen
func TestDetailIsShort(t *testing.T) {
	f := cleanLab()
	for port := range int32(500) {
		f.rules = append(f.rules, rule("sg-ai", true, port, "0.0.0.0/0"))
	}
	settings, _ := check(f)
	for _, s := range settings {
		if len(s.Detail) > 300 {
			t.Errorf("%s has %d characters", s.Name, len(s.Detail))
		}
	}
}

func calls() []string {
	api := reflect.TypeFor[EC2]()
	var names []string
	for i := range api.NumMethod() {
		names = append(names, api.Method(i).Name)
	}
	return names
}

// Both roles may use every describe call except two, which could show the startup
// scripts of older machines. This package must need neither.
func TestRolesAllowTheCalls(t *testing.T) {
	for _, call := range calls() {
		if !strings.HasPrefix(call, "Describe") || call == "DescribeInstanceAttribute" || call == "DescribeLaunchTemplateVersions" {
			t.Errorf("range-operator and range-read may not call %s", call)
		}
	}
	for _, file := range []string{"operator_policy.tf", "roles.tf"} {
		policy, err := os.ReadFile("../../terraform/bootstrap/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(policy), `"ec2:Describe*"`) {
			t.Errorf("%s does not allow ec2:Describe*", file)
		}
	}
}
