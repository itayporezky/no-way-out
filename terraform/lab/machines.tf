# The newest image of each kind, made by us. The tags matter: the account also
# holds older images that have nothing to do with this project.
data "aws_ami" "machine" {
  for_each = toset([for machine in var.machines : machine.image])

  owners      = ["self"]
  most_recent = true

  filter {
    name   = "tag:project"
    values = ["no-way-out"]
  }
  filter {
    name   = "tag:layer"
    values = ["image"]
  }
  filter {
    name   = "tag:image"
    values = [each.key]
  }
  # An image that is still being made has its tags already, but cannot boot
  filter {
    name   = "state"
    values = ["available"]
  }
}

# No key pair and no IAM role: login works with SSH certificates, and there are
# no AWS credentials to steal. No fixed private address either: a terminated
# machine keeps its address for a moment, so its replacement could not start.
resource "aws_instance" "machine" {
  for_each = var.machines

  ami           = data.aws_ami.machine[each.value.image].id
  instance_type = each.value.size

  subnet_id                   = aws_subnet.lab.id
  vpc_security_group_ids      = [aws_security_group.machines.id, aws_security_group.machine[each.key].id]
  associate_public_ip_address = false

  # A machine that powers itself off is deleted, not kept and paid for
  instance_initiated_shutdown_behavior = "terminate"

  # Every machine could otherwise ask 169.254.169.254 about itself and its account
  metadata_options {
    http_endpoint = "disabled"
  }

  # No tags here. The provider sends default_tags for the disk inside the launch
  # call, where our role needs them. Tags in this block go out in a second call,
  # which the role refuses.
  root_block_device {
    volume_type = "gp3"
    volume_size = 20 # GB, at least the size of the image
  }

  tags = { Name = "${var.lab_id}-${each.key}" }

  # Without this, the first apply after a new image was built would replace a
  # running machine. Replacing one on purpose, with -replace, uses the new image.
  lifecycle {
    ignore_changes = [ami]
  }
}
