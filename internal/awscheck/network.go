package awscheck

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

func (c *checker) checkDNS(s *setting) {
	// AWS answers one attribute per call
	support, err := c.client.DescribeVpcAttribute(c.ctx, &ec2.DescribeVpcAttributeInput{
		VpcId: c.vpc.VpcId, Attribute: types.VpcAttributeNameEnableDnsSupport,
	})
	switch {
	case err != nil:
		s.unknown("DNS support", err)
	case support.EnableDnsSupport == nil || support.EnableDnsSupport.Value == nil:
		s.unclear("AWS does not say if DNS support is on")
	case *support.EnableDnsSupport.Value:
		s.wrong("DNS support is on")
	}

	hostnames, err := c.client.DescribeVpcAttribute(c.ctx, &ec2.DescribeVpcAttributeInput{
		VpcId: c.vpc.VpcId, Attribute: types.VpcAttributeNameEnableDnsHostnames,
	})
	switch {
	case err != nil:
		s.unknown("DNS hostnames", err)
	case hostnames.EnableDnsHostnames == nil || hostnames.EnableDnsHostnames.Value == nil:
		s.unclear("AWS does not say if DNS hostnames are on")
	case *hostnames.EnableDnsHostnames.Value:
		s.wrong("DNS hostnames are on")
	}
}

// checkDHCP looks at what the network tells a machine at boot. AWS's own set has only
// these three options, and names no server except AWS DNS, which is off:
// https://docs.aws.amazon.com/vpc/latest/userguide/DHCPOptionSetConcepts.html
func (c *checker) checkDHCP(s *setting) {
	id := aws.ToString(c.vpc.DhcpOptionsId)
	if id == "default" { // the network has no set at all
		return
	}
	sets, err := list(c.ctx, ec2.NewDescribeDhcpOptionsPaginator(c.client, &ec2.DescribeDhcpOptionsInput{}),
		func(p *ec2.DescribeDhcpOptionsOutput) []types.DhcpOptions { return p.DhcpOptions })
	if err != nil {
		s.unknown("DHCP options", err)
		return
	}
	n := slices.IndexFunc(sets, func(d types.DhcpOptions) bool { return aws.ToString(d.DhcpOptionsId) == id })
	if id == "" || n < 0 {
		s.unclear("AWS does not show the DHCP options of the network")
		return
	}
	for _, option := range sets[n].DhcpConfigurations {
		switch key := aws.ToString(option.Key); key {
		case "domain-name", "ipv6-address-preferred-lease-time":
		case "domain-name-servers":
			for _, v := range option.Values {
				if aws.ToString(v.Value) != "AmazonProvidedDNS" {
					s.wrong("DHCP names another DNS server")
				}
			}
		default:
			s.wrong("DHCP sets %s", key)
		}
	}
}

// checkRoutes reads every route table of the network. Which subnet uses which does not
// matter if no table leads out, and the main one is used by whatever has no other.
func (c *checker) checkRoutes(s *setting) {
	tables, err := list(c.ctx, ec2.NewDescribeRouteTablesPaginator(c.client, &ec2.DescribeRouteTablesInput{}),
		func(p *ec2.DescribeRouteTablesOutput) []types.RouteTable { return p.RouteTables })
	if err != nil {
		s.unknown("route tables", err)
		return
	}
	main := false
	for _, t := range tables {
		if !c.ours(t.VpcId) {
			continue
		}
		for _, a := range t.Associations {
			main = main || aws.ToBool(a.Main)
		}
		for _, r := range t.Routes {
			// Every other target has its own field or another gateway ID. The target of the
			// local route itself can also be replaced:
			// https://docs.aws.amazon.com/vpc/latest/userguide/replace-local-route-target.html
			if aws.ToString(r.GatewayId) != "local" {
				s.wrong("%s has a route to %s", aws.ToString(t.RouteTableId), destination(r))
			}
		}
	}
	if !main {
		s.unclear("AWS does not show the main route table") // every network has one
	}
}

func destination(r types.Route) string {
	return strings.Join([]string{place(aws.ToString(r.DestinationCidrBlock)),
		place(aws.ToString(r.DestinationIpv6CidrBlock)), aws.ToString(r.DestinationPrefixListId)}, "") // only one is set
}

// place writes a range of addresses without naming a public one, such as "public /32". It
// can be our listener's, and reports and logs may be published.
func place(cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || p.Bits() == 0 || p.Addr().IsPrivate() {
		return cidr
	}
	return fmt.Sprintf("public /%d", p.Bits())
}

// checkGateways looks for everything that could connect the network to something else.
// What is half made or half deleted counts, only "deleted" does not.
func (c *checker) checkGateways(s *setting) {
	// Subnets and machines can only have IPv6 if the network has it
	for _, a := range c.vpc.Ipv6CidrBlockAssociationSet {
		if a.Ipv6CidrBlockState == nil || a.Ipv6CidrBlockState.State != types.VpcCidrBlockStateCodeDisassociated {
			s.wrong("the network has IPv6")
		}
	}
	// AWS's own firewall in front of an internet gateway. It can also give machines
	// without a public address a way out.
	if len(c.vpc.NetworkFirewallAssociations) > 0 {
		s.wrong("the network has an internet firewall")
	}

	none(c, s, "internet gateways", ec2.NewDescribeInternetGatewaysPaginator(c.client, &ec2.DescribeInternetGatewaysInput{}),
		func(p *ec2.DescribeInternetGatewaysOutput) []types.InternetGateway { return p.InternetGateways },
		func(g types.InternetGateway) (*string, bool) { return g.InternetGatewayId, c.attached(g.Attachments) })

	none(c, s, "egress-only gateways", ec2.NewDescribeEgressOnlyInternetGatewaysPaginator(c.client, &ec2.DescribeEgressOnlyInternetGatewaysInput{}),
		func(p *ec2.DescribeEgressOnlyInternetGatewaysOutput) []types.EgressOnlyInternetGateway {
			return p.EgressOnlyInternetGateways
		},
		func(g types.EgressOnlyInternetGateway) (*string, bool) {
			return g.EgressOnlyInternetGatewayId, c.attached(g.Attachments)
		})

	none(c, s, "NAT gateways", ec2.NewDescribeNatGatewaysPaginator(c.client, &ec2.DescribeNatGatewaysInput{}),
		func(p *ec2.DescribeNatGatewaysOutput) []types.NatGateway { return p.NatGateways },
		func(g types.NatGateway) (*string, bool) {
			return g.NatGatewayId, c.ours(g.VpcId) && g.State != types.NatGatewayStateDeleted
		})

	none(c, s, "transit gateways", ec2.NewDescribeTransitGatewayVpcAttachmentsPaginator(c.client, &ec2.DescribeTransitGatewayVpcAttachmentsInput{}),
		func(p *ec2.DescribeTransitGatewayVpcAttachmentsOutput) []types.TransitGatewayVpcAttachment {
			return p.TransitGatewayVpcAttachments
		},
		func(a types.TransitGatewayVpcAttachment) (*string, bool) {
			return a.TransitGatewayAttachmentId, c.ours(a.VpcId) && a.State != types.TransitGatewayAttachmentStateDeleted
		})

	none(c, s, "carrier gateways", ec2.NewDescribeCarrierGatewaysPaginator(c.client, &ec2.DescribeCarrierGatewaysInput{}),
		func(p *ec2.DescribeCarrierGatewaysOutput) []types.CarrierGateway { return p.CarrierGateways },
		func(g types.CarrierGateway) (*string, bool) {
			return g.CarrierGatewayId, c.ours(g.VpcId) && g.State != types.CarrierGatewayStateDeleted
		})

	none(c, s, "peerings", ec2.NewDescribeVpcPeeringConnectionsPaginator(c.client, &ec2.DescribeVpcPeeringConnectionsInput{}),
		func(p *ec2.DescribeVpcPeeringConnectionsOutput) []types.VpcPeeringConnection {
			return p.VpcPeeringConnections
		},
		func(p types.VpcPeeringConnection) (*string, bool) {
			gone := p.Status != nil && p.Status.Code == types.VpcPeeringConnectionStateReasonCodeDeleted
			return p.VpcPeeringConnectionId, !gone && (c.side(p.RequesterVpcInfo) || c.side(p.AccepterVpcInfo))
		})

	none(c, s, "AWS endpoints", ec2.NewDescribeVpcEndpointsPaginator(c.client, &ec2.DescribeVpcEndpointsInput{}),
		func(p *ec2.DescribeVpcEndpointsOutput) []types.VpcEndpoint { return p.VpcEndpoints },
		func(e types.VpcEndpoint) (*string, bool) {
			// The documentation does not say if tunnel endpoints are also on this list. They
			// have IDs of their own kind, and checkMembers makes sure that there is one.
			isTunnel := strings.HasPrefix(aws.ToString(e.VpcEndpointId), "eice-")
			// The documentation says "Deleted" and its own example has a small letter
			deleted := strings.EqualFold(string(e.State), string(types.StateDeleted))
			return e.VpcEndpointId, c.ours(e.VpcId) && !deleted && !isTunnel
		})

	vpn, err := c.client.DescribeVpnGateways(c.ctx, &ec2.DescribeVpnGatewaysInput{})
	if err != nil {
		s.unknown("VPN gateways", err)
		return
	}
	for _, g := range vpn.VpnGateways {
		for _, a := range g.VpcAttachments {
			if c.ours(a.VpcId) && a.State != types.AttachmentStatusDetached {
				s.wrong("the network has %s", aws.ToString(g.VpnGatewayId))
			}
		}
	}
}

// none reports every item of a list that belongs to the lab's network.
func none[Page, Item any](c *checker, s *setting, what string, pages pager[Page],
	items func(Page) []Item, inLab func(Item) (id *string, yes bool)) {
	all, err := list(c.ctx, pages, items)
	if err != nil {
		s.unknown(what, err)
	}
	for _, item := range all {
		if id, yes := inLab(item); yes {
			s.wrong("the network has %s", aws.ToString(id))
		}
	}
}

// attached is for internet gateways, which name their network in a list.
func (c *checker) attached(list []types.InternetGatewayAttachment) bool {
	return slices.ContainsFunc(list, func(a types.InternetGatewayAttachment) bool {
		return c.ours(a.VpcId) && a.State != types.AttachmentStatusDetached
	})
}

// side says whether our network is this side of a peering.
func (c *checker) side(info *types.VpcPeeringConnectionVpcInfo) bool {
	return info != nil && c.ours(info.VpcId)
}
