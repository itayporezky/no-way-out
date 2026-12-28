terraform {
  # True for both tools: OpenTofu 1.12 and current Terraform
  required_version = ">= 1.12.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
  }

  # Every lab has its own state file. 'tofu init' gets the bucket, whose name is
  # not in git, and key=lab/<lab_id>/terraform.tfstate as arguments.
  backend "s3" {
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1"

  # The operator role may only create things that carry the first two tags. The
  # cleanup finds what belongs to a lab by lab_id. Tags cannot change later, so
  # every apply of one lab must get the same lab_id and expires_at.
  default_tags {
    tags = {
      project    = "no-way-out"
      layer      = "lab"
      lab_id     = var.lab_id
      expires_at = var.expires_at
    }
  }
}
