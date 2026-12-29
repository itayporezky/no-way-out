// Package awscheck reads what AWS really made for a lab and compares it with the lab
// file. It only makes describe calls, and it never looks at OpenTofu's state: a rule
// that somebody added by hand is in AWS and not in the state.
//
//	settings, machines := awscheck.Check(ctx, client, labID, lab)
//
// Settings are for the verdict: the five that package verdict requires, plus
// MachinesAsAsked and DHCPHarmless. There is no error to handle. What AWS did not answer
// is an Inconclusive setting, and if the network was not found, the only setting is
// LabNetwork and the verdict reports the others as not checked.
//
// Machines are the machines of the lab file that AWS showed, sorted by name, each with
// its instance ID and private address. It can be shorter than the lab file, and then
// MachinesAsAsked is not AsExpected.
package awscheck

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/ec2"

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
// allow all of them.
type EC2 interface {
	ec2.DescribeVpcsAPIClient
}

// Check compares the lab in AWS with its lab file.
func Check(ctx context.Context, client EC2, labID string, lab *labfile.Lab) ([]verdict.Setting, []Machine) {
	return nil, nil // written in the next commits; no settings is never "ready"
}
