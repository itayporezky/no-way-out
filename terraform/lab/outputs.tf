output "instance_ids" {
  description = "Machine name to instance ID, for scripts/lab-ssh.sh."
  value       = { for name, machine in aws_instance.machine : name => machine.id }
}

output "aws_dns_address" {
  description = "Where the AWS DNS server answers when it is on: the network's first address plus two."
  value       = cidrhost(aws_vpc.lab.cidr_block, 2)
}
