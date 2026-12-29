package sweep

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// The hub's route table is the one thing that all labs share. Every lab has a route in it,
// to its own network, and must not leave it behind: the next lab in the same slot has the
// same addresses, and AWS allows only one route to them.

type hubRoute struct {
	table   string
	to      string // the addresses, such as "10.20.3.0/24"
	peering string // "" if it leads to something else
	dead    bool   // a "blackhole": its peering is gone
}

func newHubRoute(table types.RouteTable, r types.Route) hubRoute {
	to := aws.ToString(r.DestinationCidrBlock)
	if to == "" { // the other two kinds. We make none, but the audit must see them
		to = aws.ToString(r.DestinationIpv6CidrBlock) + aws.ToString(r.DestinationPrefixListId)
	}
	return hubRoute{
		table: aws.ToString(table.RouteTableId), to: to,
		peering: aws.ToString(r.VpcPeeringConnectionId), dead: r.State == types.RouteStateBlackhole,
	}
}

// A route has no ID in AWS, so this makes one up.
func (r hubRoute) id() string { return r.table + " " + r.to }

// hubRoutes reads the hub's table as it is now.
func hubRoutes(ctx context.Context, client API) ([]hubRoute, error) {
	var routes []hubRoute
	err := pages(ctx, ec2.NewDescribeRouteTablesPaginator(client, &ec2.DescribeRouteTablesInput{
		Filters: []types.Filter{
			{Name: aws.String("tag:project"), Values: []string{"no-way-out"}},
			{Name: aws.String("tag:layer"), Values: []string{"hub"}},
		},
	}), func(page *ec2.DescribeRouteTablesOutput) {
		for _, table := range page.RouteTables {
			for _, r := range table.Routes {
				routes = append(routes, newHubRoute(table, r))
			}
		}
	})
	return routes, err
}

// deleteRoute deletes a dead lab's route from the hub's table.
//
// AWS deletes a route by its addresses, and cannot check whose it is. So this reads the
// table again right before, or a slow sweep could delete the route of the next lab in the
// same slot. That leaves a gap of milliseconds. A lab that loses its route in it cannot be
// tested, but is not more open than before.
func deleteRoute(ctx context.Context, client API, old thing) error {
	routes, err := hubRoutes(ctx, client)
	if err != nil {
		return err
	}
	for _, r := range routes {
		if r.id() == old.ID && r.peering == old.peering {
			_, err := client.DeleteRoute(ctx, &ec2.DeleteRouteInput{RouteTableId: &r.table, DestinationCidrBlock: &r.to})
			return err
		}
	}
	return nil // gone already, or a newer lab's
}

// ClearRoute makes sure that the hub has no route to these addresses, so that a new lab can
// add its own. Only a dead one is deleted. One that works means that an older lab still
// has these addresses, and that is an error.
func ClearRoute(ctx context.Context, client API, addresses netip.Prefix) error {
	routes, err := hubRoutes(ctx, client)
	if err != nil {
		return err
	}
	for _, r := range routes {
		if r.to != addresses.String() {
			continue
		}
		if !r.dead {
			return fmt.Errorf("the hub still has a working route to %s, through %s. "+
				"'range status' shows whose it is, and 'range delete LAB_ID' deletes that lab", r.to, r.peering)
		}
		_, err := client.DeleteRoute(ctx, &ec2.DeleteRouteInput{RouteTableId: &r.table, DestinationCidrBlock: &r.to})
		if err != nil && !passes(err) {
			return fmt.Errorf("delete the dead route to %s: %w", r.to, err)
		}
	}
	return nil
}
