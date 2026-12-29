// Package hub reads where the hub is: the permanent network with the one tunnel endpoint
// that every lab is linked to. terraform/hub writes it to Parameter Store.
package hub

import (
	"encoding/json"
	"fmt"
	"net/netip"
)

// Parameter is the name of the address book in Parameter Store.
const Parameter = "/no-way-out/hub"

// Book is the address book.
type Book struct {
	VPCID           string       `json:"vpc_id"`
	RouteTableID    string       `json:"route_table_id"`
	SecurityGroupID string       `json:"security_group_id"`
	EndpointID      string       `json:"endpoint_id"`
	EndpointIP      netip.Addr   `json:"endpoint_ip"`
	CIDR            netip.Prefix `json:"cidr"`
}

// Parse reads the parameter. It fails if anything is missing: the settings check compares a
// lab with these values, and an empty one could fit to something that AWS left out.
func Parse(parameter []byte) (Book, error) {
	var b Book
	if err := json.Unmarshal(parameter, &b); err != nil {
		return Book{}, fmt.Errorf("read where the hub is: %w", err)
	}
	if b.VPCID == "" || b.RouteTableID == "" || b.SecurityGroupID == "" || b.EndpointID == "" {
		return Book{}, fmt.Errorf("the parameter %s does not have every ID of the hub", Parameter)
	}
	if !b.CIDR.Contains(b.EndpointIP) { // also false if one of them is missing
		return Book{}, fmt.Errorf("the parameter %s has no endpoint address inside the hub's range", Parameter)
	}
	return b, nil
}
