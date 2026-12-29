package awscheck

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

const (
	// As in terraform/lab, without "lab-<lab_id>-" in front. Each machine also has a group
	// of its own, see ownGroup.
	machinesGroup = "machines"
	hubGroup      = "hub"     // that of the tunnel endpoint
	defaultGroup  = "default" // AWS makes one in every network
)

func ownGroup(machine string) string { return "machine-" + machine }

// checkGroups compares the groups and their rules with the lab file, and those of the hub
// with the one that it should have. It returns the short names of the groups that belong
// here, by ID, or nil if AWS did not list the groups.
func (c *checker) checkGroups(s, hub *setting, machines []Machine, noMachines error) map[string]string {
	groups, err := list(c.ctx, ec2.NewDescribeSecurityGroupsPaginator(c.client, &ec2.DescribeSecurityGroupsInput{}),
		func(p *ec2.DescribeSecurityGroupsOutput) []types.SecurityGroup { return p.SecurityGroups })
	if err != nil {
		s.unknown("security groups", err)
		hub.unknown("security groups", err)
		return nil // rules and interfaces only have group IDs
	}

	missing := map[string]bool{machinesGroup: true}
	for name := range c.lab.Machines {
		missing[ownGroup(name)] = true
	}
	short := map[string]string{}
	filled := []string{c.book.SecurityGroupID} // the groups whose rules we compare
	for _, g := range groups {
		id, full := aws.ToString(g.GroupId), aws.ToString(g.GroupName)
		if c.inHub(g.VpcId) {
			// Its default group is only used by what is in it, as below
			if id == c.book.SecurityGroupID {
				short[id] = hubGroup
			} else if full != defaultGroup {
				hub.wrong("%s is not the hub's security group", id)
			}
			continue
		}
		if !c.ours(g.VpcId) {
			continue
		}
		// AWS fills the default group with "allow everything out", and our role may not
		// change it. It only does something for what is in it, and that must be nothing.
		if full == defaultGroup {
			short[id] = defaultGroup
			continue
		}
		filled = append(filled, id)
		name, ok := strings.CutPrefix(full, "lab-"+c.labID+"-")
		if !ok || !missing[name] {
			s.wrong("%s is not a security group of this lab", id)
			continue
		}
		short[id] = name
		delete(missing, name) // AWS allows each name once per network
	}
	for _, name := range slices.Sorted(maps.Keys(missing)) {
		s.wrong("the security group %s is missing", name)
	}

	if short[c.book.SecurityGroupID] == "" {
		hub.wrong("the hub's security group is missing")
	}

	c.checkRules(s, hub, filled, short, machines, noMachines)
	return short
}

func (c *checker) checkRules(s, hub *setting, groups []string, short map[string]string, machines []Machine, noMachines error) {
	address := map[string]string{}
	for _, m := range machines {
		address[m.Name] = m.PrivateIP + "/32"
	}
	want := map[string]bool{"machines in tcp 22-22 hub": true}
	for _, r := range c.lab.Allow {
		ports := fmt.Sprintf("%s %d-%d", r.Protocol, r.Port, r.Port)
		want[fmt.Sprintf("%s out %s %s", ownGroup(r.From), ports, cmp.Or(address[r.To], "the address of "+r.To))] = true
		want[fmt.Sprintf("%s in %s %s", ownGroup(r.To), ports, ownGroup(r.From))] = true
	}

	rules, err := list(c.ctx, ec2.NewDescribeSecurityGroupRulesPaginator(c.client, &ec2.DescribeSecurityGroupRulesInput{
		Filters: []types.Filter{{Name: aws.String("group-id"), Values: groups}},
	}), func(p *ec2.DescribeSecurityGroupRulesOutput) []types.SecurityGroupRule { return p.SecurityGroupRules })
	if err != nil {
		s.unknown("firewall rules", err)
		hub.unknown("firewall rules", err)
		return
	}
	var ofLab, ofHub []types.SecurityGroupRule
	for _, r := range rules {
		if aws.ToString(r.GroupId) == c.book.SecurityGroupID {
			ofHub = append(ofHub, r)
		} else {
			ofLab = append(ofLab, r)
		}
	}
	// Without the machines' addresses, every rule between them would look wrong. Check has
	// already noted that they are unknown, so this setting cannot pass.
	if noMachines == nil {
		compareRules(s, ofLab, short, want)
	}
	compareRules(hub, ofHub, short, map[string]bool{"hub out tcp 22-22 " + labRanges.String(): true})
}

func compareRules(s *setting, rules []types.SecurityGroupRule, short map[string]string, want map[string]bool) {
	for _, r := range rules {
		text := ruleText(r, short)
		if !want[text] {
			s.wrong("unexpected rule: %s", text)
		}
		delete(want, text)
	}
	for _, text := range slices.Sorted(maps.Keys(want)) {
		s.wrong("missing rule: %s", text)
	}
}

// ruleText writes a rule as "GROUP in|out PROTOCOL FROM-TO OTHER_SIDE". A group that
// does not belong here stays an ID, so it cannot pass for one that does.
func ruleText(r types.SecurityGroupRule, short map[string]string) string {
	direction := "in"
	if aws.ToBool(r.IsEgress) {
		direction = "out"
	}
	group := func(id *string) string { return cmp.Or(short[aws.ToString(id)], aws.ToString(id)) }
	other := place(aws.ToString(r.CidrIpv4)) + place(aws.ToString(r.CidrIpv6)) + aws.ToString(r.PrefixListId) // at most one is set
	if r.ReferencedGroupInfo != nil {
		other += group(r.ReferencedGroupInfo.GroupId)
	}
	return fmt.Sprintf("%s %s %s %d-%d %s", group(r.GroupId), direction, aws.ToString(r.IpProtocol),
		aws.ToInt32(r.FromPort), aws.ToInt32(r.ToPort), other)
}

// checkMembers makes sure that everything with an address in the network is a machine of
// the lab, with exactly the groups it should have.
func checkMembers(s *setting, short map[string]string, machines []Machine, cards []types.NetworkInterface) {
	want := map[string][]string{} // machine ID to its groups
	for _, m := range machines {
		want[m.InstanceID] = []string{ownGroup(m.Name), machinesGroup}
	}

	seen := map[string]int{}
	for _, n := range cards {
		id := aws.ToString(n.NetworkInterfaceId)
		owner := machineOf(n)
		groups, known := want[owner]
		if !known {
			s.wrong("%s belongs to no machine of the lab", id)
			continue
		}
		seen[owner]++
		var got []string
		for _, g := range n.Groups {
			got = append(got, cmp.Or(short[aws.ToString(g.GroupId)], aws.ToString(g.GroupId)))
		}
		slices.Sort(got)
		if !slices.Equal(got, groups) {
			s.wrong("%s has the security groups %v, not %v", id, got, groups)
		}
		// Off means that a machine may pass on traffic of others, as a router does
		if !aws.ToBool(n.SourceDestCheck) {
			s.wrong("%s may pass on traffic of other machines", id)
		}
	}
	for _, m := range machines {
		if n := seen[m.InstanceID]; n != 1 {
			s.wrong("%s has %d network interfaces, not 1", m.Name, n)
		}
	}
}
