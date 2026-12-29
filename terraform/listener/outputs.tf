# The second record tells the world the address of a name server that is inside the zone it
# serves. Without it, nobody could find the listener to ask for its address ("glue").
output "dns_records" {
  description = "The two records to add at the provider of the parent domain."
  value       = <<-EOT
    ${var.zone}.  NS  ns.${var.zone}.
    ns.${var.zone}.  A  ${aws_eip.listener.public_ip}
  EOT
}
