# The listener layer: the witness outside the labs. It stays up between labs, but its
# machine is switched off when nobody tests. docs/listener.md explains it.
terraform {
  # True for both tools: OpenTofu 1.12 and current Terraform
  required_version = ">= 1.12.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
  }

  # The bucket name is not in git, so 'tofu init' gets it as an argument
  backend "s3" {
    key          = "listener/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = {
      project = "no-way-out"
      layer   = "listener"
    }
  }
}
