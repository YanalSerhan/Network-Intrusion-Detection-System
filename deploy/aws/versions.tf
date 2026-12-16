# Phase 1 of the AWS deployment: the API and dashboard on ECS Fargate, behind
# an ALB, backed by RDS PostgreSQL, with secrets in Secrets Manager and image
# builds pushed from GitHub Actions over OIDC. The packet sensor is NOT run
# here -- it needs VPC Traffic Mirroring, which is Phase 2 (docs/AWS_DEPLOYMENT.md).
#
# This has not been `terraform apply`-ed by its author: it is reviewed and
# conventional, but the real validation is `terraform plan` against your own
# account. Run init -> validate -> plan before apply.

terraform {
  required_version = ">= 1.5"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = var.project_name
      ManagedBy = "terraform"
    }
  }
}
