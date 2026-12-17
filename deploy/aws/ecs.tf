# The API on Fargate behind an ALB. The sensor is deliberately absent: it needs
# raw packets, which in AWS means VPC Traffic Mirroring (Phase 2). This service
# runs `network-defender api`, which migrates the database on start (the same
# behaviour the Docker stack CI job asserts) and serves the REST API and the
# bundled dashboard.

resource "aws_ecs_cluster" "main" {
  name = var.project_name

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/ecs/${var.project_name}"
  retention_in_days = 30
}

resource "aws_ecs_task_definition" "app" {
  family                   = var.project_name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.task_cpu
  memory                   = var.task_memory
  execution_role_arn       = aws_iam_role.task_execution.arn
  task_role_arn            = aws_iam_role.task.arn

  container_definitions = jsonencode([
    {
      name      = "api"
      image     = "${aws_ecr_repository.app.repository_url}:${var.image_tag}"
      essential = true
      portMappings = [
        { containerPort = var.container_port, protocol = "tcp" }
      ]
      # The database is passed as components, not a URL: the app builds and
      # normalises the connection string itself, so a password with awkward
      # characters cannot corrupt a hand-written URL.
      environment = [
        { name = "ND__API__HOST", value = "0.0.0.0" },
        { name = "ND__API__PORT", value = tostring(var.container_port) },
        { name = "DATABASE_HOST", value = aws_db_instance.main.address },
        { name = "DATABASE_PORT", value = "5432" },
        { name = "DATABASE_NAME", value = var.db_name },
        { name = "DATABASE_USER", value = var.db_username },
      ]
      # The API key is injected only when auth is on. With it unset the API
      # runs open -- which is how the dashboard shows data in a self-contained
      # demo, since the dashboard's key mechanism expects an injecting proxy
      # this phase does not include. See var.api_auth_enabled and
      # docs/AWS_DEPLOYMENT.md.
      secrets = concat(
        [{ name = "DATABASE_PASSWORD", valueFrom = aws_secretsmanager_secret.db_password.arn }],
        var.api_auth_enabled
        ? [{ name = "API_KEY", valueFrom = aws_secretsmanager_secret.api_key.arn }]
        : [],
      )
      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.app.name
          "awslogs-region"        = var.region
          "awslogs-stream-prefix" = "api"
        }
      }
    }
  ])
}

resource "aws_lb" "main" {
  name               = var.project_name
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  subnets            = aws_subnet.public[*].id
}

resource "aws_lb_target_group" "app" {
  name        = var.project_name
  port        = var.container_port
  protocol    = "HTTP"
  vpc_id      = aws_vpc.main.id
  target_type = "ip"

  health_check {
    path                = "/api/v1/health/live"
    matcher             = "200"
    interval            = 30
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_ecs_service" "app" {
  name            = var.project_name
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.app.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = aws_subnet.public[*].id
    security_groups  = [aws_security_group.service.id]
    assign_public_ip = true # so the task can reach ECR/Secrets without a NAT gateway
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.app.arn
    container_name   = "api"
    container_port   = var.container_port
  }

  depends_on = [aws_lb_listener.http]

  # The deploy workflow registers new task-definition revisions and scales the
  # service out of band. Ignoring these two stops a later `terraform apply` from
  # reverting a deploy or a scaling change it did not make.
  lifecycle {
    ignore_changes = [task_definition, desired_count]
  }
}
