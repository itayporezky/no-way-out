terraform {
  # True for both tools: OpenTofu 1.12 and current Terraform
  required_version = ">= 1.12.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.9.1"
    }
  }

  # The bucket name is not in git, so 'tofu init' gets it as an argument.
  # See docs/bootstrap.md.
  backend "s3" {
    key          = "bootstrap/terraform.tfstate"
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
      layer   = "bootstrap"
    }
  }
}

data "aws_caller_identity" "current" {}
