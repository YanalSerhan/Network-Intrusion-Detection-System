output "alb_url" {
  description = "The dashboard and API, once a healthy image is deployed."
  value       = "http://${aws_lb.main.dns_name}"
}

output "ecr_repository_url" {
  description = "Where the deploy workflow pushes images."
  value       = aws_ecr_repository.app.repository_url
}

output "deploy_role_arn" {
  description = "Set this as the AWS_DEPLOY_ROLE_ARN repository variable for GitHub Actions."
  value       = aws_iam_role.deploy.arn
}

output "ecs_cluster" {
  description = "Cluster name, for the deploy workflow."
  value       = aws_ecs_cluster.main.name
}

output "ecs_service" {
  description = "Service name, for the deploy workflow."
  value       = aws_ecs_service.app.name
}

output "db_endpoint" {
  description = "RDS endpoint (private; reachable only from the service)."
  value       = aws_db_instance.main.address
}

output "service_subnets" {
  description = "Subnet IDs for a one-off task (e.g. the demo seed); see docs/AWS_DEPLOYMENT.md."
  value       = aws_subnet.public[*].id
}

output "service_subnets_csv" {
  description = "The same subnet IDs comma-joined, for the run-task network-configuration shorthand."
  value       = join(",", aws_subnet.public[*].id)
}

output "service_security_group" {
  description = "Security group a one-off task must use to reach the database."
  value       = aws_security_group.service.id
}

# ---------------------------------------------------------------------------
# Phase 2 (null until enable_phase2 = true)
# ---------------------------------------------------------------------------

output "sensor_instance_id" {
  description = "The sensor EC2 instance; connect with: aws ssm start-session --target <id>."
  value       = one(aws_instance.sensor[*].id)
}

output "workload_instance_id" {
  description = "The watched workload; SSM into it to generate traffic the sensor will see."
  value       = one(aws_instance.workload[*].id)
}

output "demo_scan_command" {
  description = "Run this from inside the workload (over SSM) to trigger a detection."
  value = var.enable_phase2 ? "sudo nmap -sS -p1-500 ${one(aws_instance.sensor[*].private_ip)}" : null
}
