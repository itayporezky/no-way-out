package awscheck

import (
	"maps"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// checkMachines compares the machines with the lab file and returns the ones that fit.
func (c *checker) checkMachines(s *setting, instances []types.Instance) []Machine {
	// The account also holds images that have nothing to do with this project
	images, err := list(c.ctx, ec2.NewDescribeImagesPaginator(c.client, &ec2.DescribeImagesInput{Owners: []string{"self"}}),
		func(p *ec2.DescribeImagesOutput) []types.Image { return p.Images })
	if err != nil {
		s.unknown("images", err)
	}
	ourImage := map[string]bool{}
	for _, i := range images {
		ourImage[aws.ToString(i.ImageId)] = tag(i.Tags, "project") == "no-way-out" && tag(i.Tags, "layer") == "image"
	}

	found := map[string]Machine{}
	for _, i := range instances {
		id := aws.ToString(i.InstanceId)
		// terraform/lab names a machine "<lab_id>-<name>"
		name, prefixed := strings.CutPrefix(tag(i.Tags, "Name"), c.labID+"-")
		asked, known := c.lab.Machines[name]
		if !prefixed || !known || !c.tagged(i.Tags) {
			s.wrong("%s is not in the lab file", id)
			continue
		}
		if _, twice := found[name]; twice {
			s.wrong("%s is a second machine called %s", id, name)
			continue
		}
		found[name] = Machine{Name: name, InstanceID: id, PrivateIP: aws.ToString(i.PrivateIpAddress)}

		if !c.ours(i.VpcId) {
			s.wrong("%s is outside the lab's network", name)
		}
		if string(i.InstanceType) != asked.Size {
			s.wrong("%s is a %s, not a %s", name, i.InstanceType, asked.Size)
		}
		if err == nil && !ourImage[aws.ToString(i.ImageId)] {
			s.wrong("%s runs %s, which is not one of our images", name, aws.ToString(i.ImageId))
		}
		if state(i) != types.InstanceStateNameRunning {
			s.unclear("%s is %s", name, state(i))
		} else if i.PrivateIpAddress == nil {
			s.unclear("%s has no private address", name)
		}
	}

	var machines []Machine
	for _, name := range slices.Sorted(maps.Keys(c.lab.Machines)) {
		if m, ok := found[name]; ok {
			machines = append(machines, m)
		} else {
			s.wrong("%s is missing", name)
		}
	}
	return machines
}

func checkMetadata(s *setting, instances []types.Instance) {
	if len(instances) == 0 {
		s.unclear("AWS shows no machine")
	}
	for _, i := range instances {
		id := aws.ToString(i.InstanceId)
		switch options := i.MetadataOptions; {
		case options == nil || options.HttpEndpoint == "":
			s.unclear("AWS does not say it for %s", id)
		case options.HttpEndpoint != types.InstanceMetadataEndpointStateDisabled:
			s.wrong("%s has it on", id)
		// The answer above is what was asked for. "pending" means that the machine is not
		// there yet:
		// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceMetadataOptionsResponse.html
		case options.State != types.InstanceMetadataOptionsStateApplied:
			s.unclear("the change is not applied yet on %s", id)
		}
	}
}

// checkIdentity needs no list of elastic addresses. One that is in use shows up on the
// network interface that it leads to.
func (c *checker) checkIdentity(s *setting, instances []types.Instance, interfaces []types.NetworkInterface) {
	for _, i := range instances {
		id := aws.ToString(i.InstanceId)
		if i.IamInstanceProfile != nil {
			s.wrong("%s has an AWS role", id)
		}
		if aws.ToString(i.KeyName) != "" {
			s.wrong("%s has a key pair", id)
		}
		if aws.ToString(i.PublicIpAddress) != "" {
			s.wrong("%s has a public address", id)
		}
	}
	for _, n := range interfaces {
		public := n.Association != nil
		for _, address := range n.PrivateIpAddresses { // one interface can have several
			public = public || address.Association != nil
		}
		if public {
			s.wrong("%s has a public address", aws.ToString(n.NetworkInterfaceId))
		}
	}

	subnets, err := list(c.ctx, ec2.NewDescribeSubnetsPaginator(c.client, &ec2.DescribeSubnetsInput{}),
		func(p *ec2.DescribeSubnetsOutput) []types.Subnet { return p.Subnets })
	if err != nil {
		s.unknown("subnets", err)
		return
	}
	subnets = slices.DeleteFunc(subnets, func(n types.Subnet) bool { return !c.ours(n.VpcId) })
	if len(subnets) == 0 {
		s.unclear("AWS shows no subnet of the lab")
	}
	for _, n := range subnets {
		if aws.ToBool(n.MapPublicIpOnLaunch) {
			s.wrong("%s gives new machines a public address", aws.ToString(n.SubnetId))
		}
	}
}
