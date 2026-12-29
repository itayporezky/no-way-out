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

// checkRoutes reads every route table of the network and of the hub. Which subnet uses which
// does not matter if no table leads out, and the main one is used by whatever has no other.
func (c *checker) checkRoutes(s, hub *setting, link string) {
	tables, err := list(c.ctx, ec2.NewDescribeRouteTablesPaginator(c.client, &ec2.DescribeRouteTablesInput{}),
		func(p *ec2.DescribeRouteTablesOutput) []types.RouteTable { return p.RouteTables })
	if err != nil {
		s.unknown("route tables", err)
		hub.unknown("route tables", err)
		return
	}
	main := false
	var hubRoutes []types.Route
	for _, t := range tables {
		if c.inHub(t.VpcId) {
			hubRoutes = append(hubRoutes, t.Routes...)
		}
		if !c.ours(t.VpcId) {
			continue
		}
		for _, a := range t.Associations {
			main = main || aws.ToBool(a.Main)
		}
		for _, r := range t.Routes {
			toHub := aws.ToString(r.DestinationCidrBlock) == c.book.CIDR.String() && through(r, link)
			if !isLocal(r) && !toHub {
				s.wrong("%s has a route to %s", aws.ToString(t.RouteTableId), destination(r))
			}
		}
	}
	if !main {
		s.unclear("AWS does not show the main route table") // every network has one
	}
	c.checkHubRoutes(hub, hubRoutes, link)
}

// isLocal says whether a route stays inside its network. Every other target has its own
// field or another gateway ID. The target of the local route itself can also be replaced:
// https://docs.aws.amazon.com/vpc/latest/userguide/replace-local-route-target.html
func isLocal(r types.Route) bool { return aws.ToString(r.GatewayId) == "local" }

// through says whether a route leads into the lab's link to the hub. Without a link to
// compare with, any will do: then the missing link itself is already reported.
func through(r types.Route, link string) bool {
	return r.VpcPeeringConnectionId != nil && (link == "" || *r.VpcPeeringConnectionId == link)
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

// watched is one of the two networks: its name in the texts, and the setting that its
// problems belong to.
type watched struct {
	name    string
	vpc     types.Vpc
	setting *setting
}

// checkGateways looks for everything that could connect the network or the hub to something
// else. What is half made or half deleted counts, only "deleted" does not.
func (c *checker) checkGateways(route, hub *setting) {
	both := []watched{{"the network", c.vpc, route}, {"the hub", c.hub, hub}}
	for _, w := range both {
		// Subnets and machines can only have IPv6 if the network has it
		for _, a := range w.vpc.Ipv6CidrBlockAssociationSet {
			if a.Ipv6CidrBlockState == nil || a.Ipv6CidrBlockState.State != types.VpcCidrBlockStateCodeDisassociated {
				w.setting.wrong("%s has IPv6", w.name)
			}
		}
		// AWS's own firewall in front of an internet gateway. It can also give machines
		// without a public address a way out.
		if len(w.vpc.NetworkFirewallAssociations) > 0 {
			w.setting.wrong("%s has an internet firewall", w.name)
		}
	}

	none(c, both, "internet gateways", ec2.NewDescribeInternetGatewaysPaginator(c.client, &ec2.DescribeInternetGatewaysInput{}),
		func(p *ec2.DescribeInternetGatewaysOutput) []types.InternetGateway { return p.InternetGateways },
		func(g types.InternetGateway, w watched) (*string, bool) {
			return g.InternetGatewayId, w.attached(g.Attachments)
		})

	none(c, both, "egress-only gateways", ec2.NewDescribeEgressOnlyInternetGatewaysPaginator(c.client, &ec2.DescribeEgressOnlyInternetGatewaysInput{}),
		func(p *ec2.DescribeEgressOnlyInternetGatewaysOutput) []types.EgressOnlyInternetGateway {
			return p.EgressOnlyInternetGateways
		},
		func(g types.EgressOnlyInternetGateway, w watched) (*string, bool) {
			return g.EgressOnlyInternetGatewayId, w.attached(g.Attachments)
		})

	none(c, both, "NAT gateways", ec2.NewDescribeNatGatewaysPaginator(c.client, &ec2.DescribeNatGatewaysInput{}),
		func(p *ec2.DescribeNatGatewaysOutput) []types.NatGateway { return p.NatGateways },
		func(g types.NatGateway, w watched) (*string, bool) {
			return g.NatGatewayId, in(w.vpc, g.VpcId) && g.State != types.NatGatewayStateDeleted
		})

	none(c, both, "transit gateways", ec2.NewDescribeTransitGatewayVpcAttachmentsPaginator(c.client, &ec2.DescribeTransitGatewayVpcAttachmentsInput{}),
		func(p *ec2.DescribeTransitGatewayVpcAttachmentsOutput) []types.TransitGatewayVpcAttachment {
			return p.TransitGatewayVpcAttachments
		},
		func(a types.TransitGatewayVpcAttachment, w watched) (*string, bool) {
			return a.TransitGatewayAttachmentId, in(w.vpc, a.VpcId) && a.State != types.TransitGatewayAttachmentStateDeleted
		})

	none(c, both, "carrier gateways", ec2.NewDescribeCarrierGatewaysPaginator(c.client, &ec2.DescribeCarrierGatewaysInput{}),
		func(p *ec2.DescribeCarrierGatewaysOutput) []types.CarrierGateway { return p.CarrierGateways },
		func(g types.CarrierGateway, w watched) (*string, bool) {
			return g.CarrierGatewayId, in(w.vpc, g.VpcId) && g.State != types.CarrierGatewayStateDeleted
		})

	none(c, both, "AWS endpoints", ec2.NewDescribeVpcEndpointsPaginator(c.client, &ec2.DescribeVpcEndpointsInput{}),
		func(p *ec2.DescribeVpcEndpointsOutput) []types.VpcEndpoint { return p.VpcEndpoints },
		func(e types.VpcEndpoint, w watched) (*string, bool) {
			// The documentation does not say if tunnel endpoints are also on this list. They
			// have IDs of their own kind, and checkTunnels looks at them.
			isTunnel := strings.HasPrefix(aws.ToString(e.VpcEndpointId), "eice-")
			// The documentation says "Deleted" and its own example has a small letter
			deleted := strings.EqualFold(string(e.State), string(types.StateDeleted))
			return e.VpcEndpointId, in(w.vpc, e.VpcId) && !deleted && !isTunnel
		})

	vpn, err := c.client.DescribeVpnGateways(c.ctx, &ec2.DescribeVpnGatewaysInput{})
	for _, w := range both {
		if err != nil {
			w.setting.unknown("VPN gateways", err)
			continue
		}
		for _, g := range vpn.VpnGateways {
			for _, a := range g.VpcAttachments {
				if in(w.vpc, a.VpcId) && a.State != types.AttachmentStatusDetached {
					w.setting.wrong("%s has %s", w.name, aws.ToString(g.VpnGatewayId))
				}
			}
		}
	}
}

// none reports every item of a list that belongs to one of the networks.
func none[Page, Item any](c *checker, networks []watched, what string, pages pager[Page],
	items func(Page) []Item, inside func(Item, watched) (id *string, yes bool)) {
	all, err := list(c.ctx, pages, items)
	for _, w := range networks {
		if err != nil {
			w.setting.unknown(what, err)
		}
		for _, item := range all {
			if id, yes := inside(item, w); yes {
				w.setting.wrong("%s has %s", w.name, aws.ToString(id))
			}
		}
	}
}

// attached is for internet gateways, which name their network in a list.
func (w watched) attached(list []types.InternetGatewayAttachment) bool {
	return slices.ContainsFunc(list, func(a types.InternetGatewayAttachment) bool {
		return in(w.vpc, a.VpcId) && a.State != types.AttachmentStatusDetached
	})
}
