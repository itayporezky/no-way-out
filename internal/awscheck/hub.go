package awscheck

import (
	"net/netip"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/itayporezky/no-way-out/internal/lock"
)

// labRanges holds the addresses of every slot, see docs/parallel.md.
var labRanges = netip.MustParsePrefix("10.20.0.0/16")

// links returns every peering of the account that is not over yet. AWS shows the others for
// hours, and they carry nothing.
func (c *checker) links() ([]types.VpcPeeringConnection, error) {
	all, err := list(c.ctx, ec2.NewDescribeVpcPeeringConnectionsPaginator(c.client, &ec2.DescribeVpcPeeringConnectionsInput{}),
		func(p *ec2.DescribeVpcPeeringConnectionsOutput) []types.VpcPeeringConnection {
			return p.VpcPeeringConnections
		})
	return slices.DeleteFunc(all, func(p types.VpcPeeringConnection) bool {
		switch linkState(p) {
		case types.VpcPeeringConnectionStateReasonCodeDeleted, types.VpcPeeringConnectionStateReasonCodeFailed,
			types.VpcPeeringConnectionStateReasonCodeRejected, types.VpcPeeringConnectionStateReasonCodeExpired:
			return true
		}
		return false
	}), err
}

func linkState(p types.VpcPeeringConnection) types.VpcPeeringConnectionStateReasonCode {
	if p.Status == nil {
		return "in an unknown state"
	}
	return p.Status.Code
}

// sides returns the network that asked for a link and the one that accepted it.
func sides(p types.VpcPeeringConnection) (asked, accepted types.VpcPeeringConnectionVpcInfo) {
	if p.RequesterVpcInfo != nil {
		asked = *p.RequesterVpcInfo
	}
	if p.AccepterVpcInfo != nil {
		accepted = *p.AccepterVpcInfo
	}
	return asked, accepted
}

// checkLink makes sure that the lab is linked to the hub and to nothing else. It returns the
// ID of that link, or "" if there is none.
func (c *checker) checkLink(s *setting, links []types.VpcPeeringConnection) string {
	link := ""
	for _, p := range links {
		id := aws.ToString(p.VpcPeeringConnectionId)
		asked, accepted := sides(p)
		switch {
		case !c.ours(asked.VpcId) && !c.ours(accepted.VpcId):
		case !c.inHub(accepted.VpcId) || link != "":
			s.wrong("%s is a link that this lab should not have", id)
		default:
			link = id
			if linkState(p) != types.VpcPeeringConnectionStateReasonCodeActive {
				s.unclear("%s is %s", id, linkState(p))
			}
		}
	}
	if link == "" {
		s.wrong("the network is not linked to the hub")
	}
	return link
}

// checkHubLinks makes sure that the hub is linked to labs only. The networks were read after
// the links. So a network of this account that is not on the list has just been deleted,
// together with its lab.
func (c *checker) checkHubLinks(s *setting, links []types.VpcPeeringConnection, vpcs []types.Vpc) {
	for _, p := range links {
		hub, other := sides(p)
		if !c.inHub(hub.VpcId) {
			hub, other = other, hub
		}
		if !c.inHub(hub.VpcId) {
			continue
		}
		n := slices.IndexFunc(vpcs, func(v types.Vpc) bool { return in(v, other.VpcId) })
		isLab := n >= 0 && tag(vpcs[n].Tags, "project") == "no-way-out" && tag(vpcs[n].Tags, "layer") == "lab"
		justDeleted := n < 0 && aws.ToString(other.OwnerId) == aws.ToString(hub.OwnerId) &&
			aws.ToString(other.Region) == aws.ToString(hub.Region)
		if !isLab && !justDeleted {
			s.wrong("%s links the hub to something that is no lab", aws.ToString(p.VpcPeeringConnectionId))
		}
	}
}

// checkHubRoutes reads the routes to all labs. A dead one of another lab is no problem: it
// leads nowhere, and that lab's timer or the next lab in its slot removes it.
func (c *checker) checkHubRoutes(s *setting, routes []types.Route, link string) {
	found := false
	for _, r := range routes {
		if isLocal(r) {
			continue
		}
		to, err := netip.ParsePrefix(aws.ToString(r.DestinationCidrBlock))
		if err != nil || !ofASlot(to) || r.VpcPeeringConnectionId == nil {
			s.wrong("the hub has a route to %s", destination(r))
			continue
		}
		if to == c.addresses {
			found = true
			if !through(r, link) {
				s.wrong("the hub's route to this lab leads into another link")
			}
		} else if link != "" && through(r, link) {
			s.wrong("the hub has a route to %s through this lab's link", to)
		}
	}
	if !found {
		s.unclear("the hub has no route to this lab")
	}
}

// ofASlot says whether these are the addresses that a lab can have.
func ofASlot(addresses netip.Prefix) bool {
	for slot := 1; slot <= lock.Slots; slot++ {
		if addresses == lock.Addresses(slot) {
			return true
		}
	}
	return false
}

// checkTunnels makes sure that the hub's endpoint is the only thing in the hub that has an
// address, so there is no machine either. And the lab must have no endpoint of its own.
func (c *checker) checkTunnels(firewall, hub *setting, tunnels []types.Ec2InstanceConnectEndpoint, cards []types.NetworkInterface) {
	cardOf := map[string]bool{}
	found := 0
	for _, e := range tunnels {
		id := aws.ToString(e.InstanceConnectEndpointId)
		if c.ours(e.VpcId) {
			firewall.wrong("the network has a tunnel endpoint of its own, %s", id)
			continue
		}
		if id != c.book.EndpointID {
			hub.wrong("the hub has another tunnel endpoint, %s", id)
			continue
		}
		found++
		if e.State != types.Ec2InstanceConnectEndpointStateCreateComplete {
			hub.unclear("%s is %s", id, e.State)
		}
		if aws.ToBool(e.PreserveClientIp) {
			hub.wrong("%s passes on the addresses of its users", id)
		}
		for _, n := range e.NetworkInterfaceIds {
			cardOf[n] = true
		}
	}
	if found == 0 {
		hub.wrong("the hub has no tunnel endpoint")
	}

	for _, n := range cards {
		id := aws.ToString(n.NetworkInterfaceId)
		if !c.inHub(n.VpcId) {
			continue
		}
		if !cardOf[id] {
			hub.wrong("%s in the hub does not belong to the tunnel endpoint", id)
			continue
		}
		delete(cardOf, id)
		if len(n.Groups) != 1 || aws.ToString(n.Groups[0].GroupId) != c.book.SecurityGroupID {
			hub.wrong("the tunnel endpoint does not have exactly the hub's security group")
		}
		if aws.ToString(n.PrivateIpAddress) != c.book.EndpointIP.String() {
			hub.wrong("the tunnel endpoint does not have the address in the address book")
		}
	}
	if len(cardOf) > 0 {
		hub.unclear("AWS does not show the network interface of the tunnel endpoint")
	}
}
