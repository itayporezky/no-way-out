// Package awscheck reads what AWS really made for a lab, and for the hub that all labs are
// linked to, and compares it with the lab file. It only makes describe calls, and it never
// looks at OpenTofu's state: a rule that somebody added by hand is in AWS and not in the
// state.
//
//	settings, machines := awscheck.Check(ctx, client, book, labID, addresses, lab)
//
// The book says where the hub is, and the addresses are those of the lab's slot. Other labs
// come and go while this runs, so their links and routes are only wrong if no lab could have
// them.
//
// Settings are for the verdict: the six that package verdict requires, plus LabNetwork,
// MachinesAsAsked and DHCPHarmless. There is no error to handle. What AWS did not answer
// is an Inconclusive setting. If the network was not found, the only setting is
// LabNetwork, and the verdict reports the others as not checked.
//
// Machines are the machines of the lab file that AWS showed, sorted by name, each with
// its instance ID and private address. It can be shorter than the lab file, and then
// MachinesAsAsked is not AsExpected.
//
// Two things are not visible to describe calls of EC2:
//   - A VPC Lattice association. Machines could only use it through an outbound rule to
//     Lattice's addresses, and FirewallAsAsked finds every rule that nobody asked for:
//     https://docs.aws.amazon.com/vpc-lattice/latest/ug/security-groups.html
//   - The AWS time service, which has no switch (see verdict.TimeService).
package awscheck

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/itayporezky/no-way-out/internal/hub"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// Settings that only this package names. The verdict also counts them.
const (
	LabNetwork      = "lab-network"
	MachinesAsAsked = "machines-as-asked"
	DHCPHarmless    = "dhcp-harmless"
)

// Machine is one running machine of the lab.
type Machine struct {
	Name       string // as in the lab file
	InstanceID string
	PrivateIP  string
}

// EC2 is every call that this package makes. The roles in terraform/bootstrap must
// allow all of them, and a test compares the two.
type EC2 interface {
	ec2.DescribeCarrierGatewaysAPIClient
	ec2.DescribeDhcpOptionsAPIClient
	ec2.DescribeEgressOnlyInternetGatewaysAPIClient
	ec2.DescribeImagesAPIClient
	ec2.DescribeInstanceConnectEndpointsAPIClient
	ec2.DescribeInstancesAPIClient
	ec2.DescribeInternetGatewaysAPIClient
	ec2.DescribeNatGatewaysAPIClient
	ec2.DescribeNetworkInterfacesAPIClient
	ec2.DescribeRouteTablesAPIClient
	ec2.DescribeSecurityGroupRulesAPIClient
	ec2.DescribeSecurityGroupsAPIClient
	ec2.DescribeSubnetsAPIClient
	ec2.DescribeTransitGatewayVpcAttachmentsAPIClient
	ec2.DescribeVpcEndpointsAPIClient
	ec2.DescribeVpcPeeringConnectionsAPIClient
	ec2.DescribeVpcsAPIClient
	// These two have no pages
	DescribeVpcAttribute(context.Context, *ec2.DescribeVpcAttributeInput, ...func(*ec2.Options)) (*ec2.DescribeVpcAttributeOutput, error)
	DescribeVpnGateways(context.Context, *ec2.DescribeVpnGatewaysInput, ...func(*ec2.Options)) (*ec2.DescribeVpnGatewaysOutput, error)
}

// Check compares the lab in AWS with its lab file, and the hub with what it should be.
func Check(ctx context.Context, client EC2, book hub.Book, labID string, addresses netip.Prefix, lab *labfile.Lab) ([]verdict.Setting, []Machine) {
	c := &checker{ctx: ctx, client: client, book: book, labID: labID, addresses: addresses, lab: lab}

	// The links before the networks, see checkHubLinks
	links, noLinks := c.links()
	network := &setting{name: LabNetwork, good: "one network, with the addresses of its slot"}
	hub := &setting{name: verdict.HubAsExpected, good: "one tunnel endpoint that may only reach SSH, and links to labs only"}
	vpcs, found := c.findNetworks(network, hub)
	if !found {
		return []verdict.Setting{network.result()}, nil
	}

	dns := &setting{name: verdict.DNSOff, good: "DNS support and DNS hostnames are off"}
	metadata := &setting{name: verdict.MetadataOff, good: "the metadata service is off on every machine"}
	route := &setting{name: verdict.NoRouteOut, good: "no gateway, AWS endpoint or IPv6, and the only link and route lead to the hub"}
	identity := &setting{name: verdict.NoIdentity, good: "no AWS role, key pair or public address"}
	firewall := &setting{name: verdict.FirewallAsAsked, good: "only the rules of the lab file, and SSH from the hub"}
	asked := &setting{name: MachinesAsAsked, good: "exactly the machines of the lab file, from our own images"}
	dhcp := &setting{name: DHCPHarmless, good: "DHCP names no server except AWS DNS"}

	c.checkDNS(dns, c.vpc)
	c.checkDNS(hub, c.hub)
	c.checkDHCP(dhcp)
	c.checkGateways(route, hub)
	link := ""
	if noLinks == nil {
		link = c.checkLink(route, links)
		c.checkHubLinks(hub, links, vpcs)
	} else {
		route.unknown("links to other networks", noLinks)
		hub.unknown("links to other networks", noLinks)
	}
	c.checkRoutes(route, hub, link)

	// Each of these lists is evidence for several settings, so if AWS does not give
	// one, none of those settings may pass.
	instances, noInstances := c.instances()
	allCards, noCards := c.cards()
	cards := c.cardsOfLab(allCards, instances)
	tunnels, noTunnels := c.tunnels()
	var machines []Machine
	if noInstances == nil {
		machines = c.checkMachines(asked, instances)
		checkMetadata(metadata, instances)
	} else {
		for _, s := range []*setting{metadata, identity, firewall, asked} {
			s.unknown("machines", noInstances)
		}
	}
	groups := c.checkGroups(firewall, hub, machines, noInstances)
	if noCards != nil {
		for _, s := range []*setting{identity, firewall, hub} {
			s.unknown("network interfaces", noCards)
		}
	}
	if noTunnels != nil {
		firewall.unknown("tunnel endpoints", noTunnels)
		hub.unknown("tunnel endpoints", noTunnels)
	}
	c.checkIdentity(identity, instances, cards)
	// With half of the evidence, our own things would look like strangers
	if groups != nil && noInstances == nil && noCards == nil {
		checkMembers(firewall, groups, machines, cards)
	}
	if noTunnels == nil && noCards == nil {
		c.checkTunnels(firewall, hub, tunnels, allCards)
	}

	var settings []verdict.Setting
	for _, s := range []*setting{network, dns, metadata, route, identity, firewall, asked, dhcp, hub} {
		settings = append(settings, s.result())
	}
	return settings, machines
}

type checker struct {
	ctx       context.Context
	client    EC2
	book      hub.Book
	labID     string
	addresses netip.Prefix
	lab       *labfile.Lab
	vpc       types.Vpc // the lab's network
	hub       types.Vpc
}

// ours says whether something is in the lab's network.
func (c *checker) ours(vpcID *string) bool { return in(c.vpc, vpcID) }

// inHub says whether something is in the hub.
func (c *checker) inHub(vpcID *string) bool { return in(c.hub, vpcID) }

func in(vpc types.Vpc, id *string) bool { return aws.ToString(id) == aws.ToString(vpc.VpcId) }

// tagged says whether something carries the tags of this lab.
func (c *checker) tagged(tags []types.Tag) bool {
	return tag(tags, "project") == "no-way-out" && tag(tags, "lab_id") == c.labID
}

func tag(tags []types.Tag, key string) string {
	for _, t := range tags {
		if aws.ToString(t.Key) == key {
			return aws.ToString(t.Value)
		}
	}
	return ""
}

// findNetworks looks for the lab's network and the hub, and returns every network of the
// account. It returns false if there is not exactly one of the lab.
func (c *checker) findNetworks(network, hub *setting) ([]types.Vpc, bool) {
	vpcs, err := list(c.ctx, ec2.NewDescribeVpcsPaginator(c.client, &ec2.DescribeVpcsInput{}),
		func(p *ec2.DescribeVpcsOutput) []types.Vpc { return p.Vpcs })
	if err != nil {
		network.unknown("networks", err)
		return nil, false
	}

	found := 0
	c.hub.VpcId = &c.book.VPCID
	for _, v := range vpcs {
		if c.tagged(v.Tags) {
			c.vpc = v
			found++
		}
		if c.inHub(v.VpcId) {
			c.hub = v
		}
	}
	switch {
	case found == 0:
		network.unclear("AWS shows no network of this lab")
		return nil, false
	case found > 1:
		network.wrong("%d networks have the tags of this lab", found)
		return nil, false
	}
	checkAddresses(network, c.vpc, c.addresses)
	if c.hub.CidrBlock == nil {
		hub.unclear("AWS does not show the hub")
	} else {
		checkAddresses(hub, c.hub, c.book.CIDR)
	}
	return vpcs, true
}

// checkAddresses makes sure that a network has this range of addresses and no second one.
func checkAddresses(s *setting, vpc types.Vpc, want netip.Prefix) {
	ranges := []string{aws.ToString(vpc.CidrBlock)}
	for _, a := range vpc.CidrBlockAssociationSet {
		if a.CidrBlockState == nil || a.CidrBlockState.State != types.VpcCidrBlockStateCodeDisassociated {
			ranges = append(ranges, aws.ToString(a.CidrBlock))
		}
	}
	for _, r := range ranges {
		if r != want.String() {
			s.wrong("the network has the addresses %s, not only %s", place(r), want)
		}
	}
}

// ----------------------------------------------------------------- Results

// A setting collects what speaks against it. The texts hold only IDs, sizes, ports and
// error codes from AWS, never a tag, a message or a public address (see place), so they
// are safe to print.
type setting struct {
	name   string
	good   string // the detail if nothing speaks against it
	bad    []string
	doubts []string
}

func (s *setting) wrong(format string, args ...any) {
	s.bad = append(s.bad, fmt.Sprintf(format, args...))
}
func (s *setting) unclear(format string, args ...any) {
	s.doubts = append(s.doubts, fmt.Sprintf(format, args...))
}

// unknown means that AWS did not answer. AWS puts account IDs in its messages, so only
// the error code is kept.
func (s *setting) unknown(what string, err error) {
	reason := "no answer"
	var fromAWS smithy.APIError
	if errors.As(err, &fromAWS) {
		reason = fromAWS.ErrorCode()
	}
	s.unclear("cannot see the %s: %s", what, reason)
}

func (s *setting) result() verdict.Setting {
	switch {
	case len(s.bad) > 0:
		return verdict.Setting{Name: s.name, Status: verdict.WrongSetting, Detail: short(s.bad)}
	case len(s.doubts) > 0:
		return verdict.Setting{Name: s.name, Status: verdict.Inconclusive, Detail: short(s.doubts)}
	}
	return verdict.Setting{Name: s.name, Status: verdict.AsExpected, Detail: s.good}
}

func short(problems []string) string {
	const limit = 3
	if len(problems) > limit {
		return fmt.Sprintf("%s; and %d more", strings.Join(problems[:limit], "; "), len(problems)-limit)
	}
	return strings.Join(problems, "; ")
}

// ------------------------------------------------------------------- Lists

type pager[Page any] interface {
	HasMorePages() bool
	NextPage(context.Context, ...func(*ec2.Options)) (Page, error)
}

// list reads every page. Half a list is an error, because it would look like a full one.
func list[Page, Item any](ctx context.Context, pages pager[Page], items func(Page) []Item) ([]Item, error) {
	var all []Item
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		all = append(all, items(page)...)
	}
	return all, nil
}

// instances returns every machine in the network, plus those with the lab's tags that
// are somewhere else. AWS keeps showing a deleted machine for about an hour.
func (c *checker) instances() ([]types.Instance, error) {
	all, err := list(c.ctx, ec2.NewDescribeInstancesPaginator(c.client, &ec2.DescribeInstancesInput{}),
		func(p *ec2.DescribeInstancesOutput) []types.Instance {
			var page []types.Instance
			for _, r := range p.Reservations {
				page = append(page, r.Instances...)
			}
			return page
		})
	return slices.DeleteFunc(all, func(i types.Instance) bool {
		return !c.ours(i.VpcId) && !c.tagged(i.Tags) || state(i) == types.InstanceStateNameTerminated
	}), err
}

func state(i types.Instance) types.InstanceStateName {
	if i.State == nil {
		return "in an unknown state"
	}
	return i.State.Name
}

// cards returns every network interface of the account.
func (c *checker) cards() ([]types.NetworkInterface, error) {
	return list(c.ctx, ec2.NewDescribeNetworkInterfacesPaginator(c.client, &ec2.DescribeNetworkInterfacesInput{}),
		func(p *ec2.DescribeNetworkInterfacesOutput) []types.NetworkInterface { return p.NetworkInterfaces })
}

// cardsOfLab returns the ones in the lab's network, plus those that connect a lab machine
// to another network.
func (c *checker) cardsOfLab(all []types.NetworkInterface, instances []types.Instance) []types.NetworkInterface {
	attached := map[string]bool{}
	for _, i := range instances {
		attached[aws.ToString(i.InstanceId)] = true
	}
	var cards []types.NetworkInterface
	for _, n := range all {
		if c.ours(n.VpcId) || attached[machineOf(n)] {
			cards = append(cards, n)
		}
	}
	return cards
}

// machineOf returns the ID of the machine that an interface belongs to, or "".
func machineOf(n types.NetworkInterface) string {
	if n.Attachment == nil {
		return ""
	}
	return aws.ToString(n.Attachment.InstanceId)
}

// tunnels returns the Instance Connect Endpoints in the lab's network and in the hub.
func (c *checker) tunnels() ([]types.Ec2InstanceConnectEndpoint, error) {
	all, err := list(c.ctx, ec2.NewDescribeInstanceConnectEndpointsPaginator(c.client, &ec2.DescribeInstanceConnectEndpointsInput{}),
		func(p *ec2.DescribeInstanceConnectEndpointsOutput) []types.Ec2InstanceConnectEndpoint {
			return p.InstanceConnectEndpoints
		})
	return slices.DeleteFunc(all, func(e types.Ec2InstanceConnectEndpoint) bool {
		return !c.ours(e.VpcId) && !c.inHub(e.VpcId) || e.State == types.Ec2InstanceConnectEndpointStateDeleteComplete
	}), err
}
