variable "region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Name prefix for all resources."
  type        = string
  default     = "network-defender"
}

variable "github_repository" {
  description = "owner/repo allowed to assume the deploy role over OIDC, e.g. YanalSerhan/Network-Intrusion-Detection-System."
  type        = string
}

variable "vpc_cidr" {
  description = "CIDR for the deployment VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "container_port" {
  description = "Port the API listens on inside the container."
  type        = number
  default     = 8000
}

variable "task_cpu" {
  description = "Fargate task CPU units (256 = 0.25 vCPU)."
  type        = number
  default     = 512
}

variable "task_memory" {
  description = "Fargate task memory (MiB)."
  type        = number
  default     = 1024
}

variable "desired_count" {
  description = "Number of API tasks to run."
  type        = number
  default     = 1
}

variable "db_instance_class" {
  description = "RDS instance class. db.t4g.micro is the cheapest Graviton option."
  type        = string
  default     = "db.t4g.micro"
}

variable "db_allocated_storage" {
  description = "RDS storage in GiB."
  type        = number
  default     = 20
}

variable "db_name" {
  description = "Initial database name."
  type        = string
  default     = "network_defender"
}

variable "db_username" {
  description = "Master database username."
  type        = string
  default     = "defender"
}

variable "api_auth_enabled" {
  description = "Inject the API key so the API requires X-API-Key. Set false for a self-contained demo where the dashboard must show data without an authenticating proxy; the API is then open, so only do this for a throwaway stack with no real data."
  type        = bool
  default     = true
}

variable "db_backup_retention_period" {
  description = "Days of automated RDS backups. The AWS Free plan requires 0; raise it (e.g. 7) on a paid plan for real data."
  type        = number
  default     = 0
}

variable "image_tag" {
  description = "Container image tag to run. The deploy workflow overrides this per push; the default lets the first apply stand up the service before any image exists."
  type        = string
  default     = "bootstrap"
}
