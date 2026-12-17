# A small VPC with two public subnets across two AZs. Phase 1 runs the Fargate
# tasks in the public subnets with a public IP so they can reach ECR, Secrets
# Manager and CloudWatch without a NAT gateway (~$32/mo saved). Inbound is still
# closed: the task security group accepts traffic only from the load balancer.
# docs/AWS_DEPLOYMENT.md explains how to move to private subnets + VPC endpoints
# for production.

data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${var.project_name}-vpc" }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${var.project_name}-igw" }
}

resource "aws_subnet" "public" {
  count                   = 2
  vpc_id                  = aws_vpc.main.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = true
  tags                    = { Name = "${var.project_name}-public-${count.index}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = { Name = "${var.project_name}-public-rt" }
}

resource "aws_route_table_association" "public" {
  count          = length(aws_subnet.public)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# The load balancer: open to the internet on port 80.
resource "aws_security_group" "alb" {
  name        = "${var.project_name}-alb"
  description = "Ingress to the application load balancer."
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTP from anywhere"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project_name}-alb" }
}

# The API tasks: reachable only from the load balancer, on the container port.
resource "aws_security_group" "service" {
  name        = "${var.project_name}-service"
  description = "The API tasks. Inbound only from the load balancer."
  vpc_id      = aws_vpc.main.id

  ingress {
    description     = "App traffic from the load balancer only"
    from_port       = var.container_port
    to_port         = var.container_port
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project_name}-service" }
}

# The database: reachable only from the API tasks, on PostgreSQL's port.
resource "aws_security_group" "database" {
  name        = "${var.project_name}-database"
  description = "PostgreSQL, reachable only from the API tasks."
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "PostgreSQL from the API service, and the sensor when Phase 2 is on"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    # The splat is empty until Phase 2 creates the sensor SG, so this reads as
    # "service only" for a Phase 1 deployment and gains the sensor when enabled.
    security_groups = concat([aws_security_group.service.id], aws_security_group.sensor[*].id)
  }

  tags = { Name = "${var.project_name}-database" }
}
