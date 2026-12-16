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
