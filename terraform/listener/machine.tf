# The same image as the lab machines. It boots without the metadata service and trusts
# our SSH certificates. 'just listener-deploy' then turns it into the listener.
data "aws_ami" "base" {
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
    values = ["base"]
  }
  # An image that is still being made has its tags already, but cannot boot
  filter {
    name   = "state"
    values = ["available"]
  }
}

# Strangers can reach this machine, so there is nothing on it to steal: no AWS role, no
# key pair and no secret.
resource "aws_instance" "listener" {
  ami = data.aws_ami.base.id

  # t2, not t3: when strangers keep it busy it gets slower. A t3 would cost more instead.
  # https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/burstable-credits-baseline-concepts.html
  instance_type = "t2.micro"

  # Do not add "associate_public_ip_address = false". The provider reads the fixed address
  # below as "true", and would then replace this machine at every apply. The subnet gives
  # out no public addresses anyway.
  # https://github.com/hashicorp/terraform-provider-aws/issues/47100
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.listener.id]

  # The machine switches itself off after some hours (setup.sh). Unlike a lab machine,
  # it must then still be there for the next test.
  instance_initiated_shutdown_behavior = "stop"

  metadata_options {
    http_endpoint = "disabled"
  }

  # Without a key ID, AWS uses the account's own key for disks. Every role in the account
  # may use that one through EBS, so range-operator can start the machine:
  # https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html
  root_block_device {
    volume_type = "gp3"
    volume_size = 8 # GB, the size of the image
    encrypted   = true
  }

  tags = { Name = "listener" }

  # Without this, the first apply after a new image was built would replace the machine.
  # docs/listener.md says when to replace it on purpose.
  lifecycle {
    ignore_changes = [ami]
  }
}

# A fixed address, because the DNS records at the domain's provider contain it. Without
# one, AWS gives the machine another address after every stop. It costs the same whether
# the machine runs or not.
resource "aws_eip" "listener" {
  domain   = "vpc"
  instance = aws_instance.listener.id

  tags = { Name = "listener" }

  depends_on = [aws_internet_gateway.listener]
}
