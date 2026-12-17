# Phase 2, part 1: the two EC2 instances. The sensor decapsulates mirrored
# traffic and runs the sensor container; the workload is the thing being
# watched. Everything here is gated on var.enable_phase2 (count), so Phase 1
# stands up without any of it.
#
# Both instances are reached over SSM Session Manager, not SSH: no key pairs,
# no inbound ports, no bastion. Both must be Nitro -- a requirement of VPC
# Traffic Mirroring for the source, and the natural choice for the target.

data "aws_ssm_parameter" "al2023" {
  count = var.enable_phase2 ? 1 : 0
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# ---------------------------------------------------------------------------
# IAM: one role per instance, least privilege
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "ec2_assume" {
  count = var.enable_phase2 ? 1 : 0
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "sensor" {
  count              = var.enable_phase2 ? 1 : 0
  name               = "${var.project_name}-sensor"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume[0].json
}

# SSM for access, ECR read to pull the image.
resource "aws_iam_role_policy_attachment" "sensor_ssm" {
  count      = var.enable_phase2 ? 1 : 0
  role       = aws_iam_role.sensor[0].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy_attachment" "sensor_ecr" {
  count      = var.enable_phase2 ? 1 : 0
  role       = aws_iam_role.sensor[0].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryReadOnly"
}

# Read the one database secret, by ARN, and nothing else.
resource "aws_iam_role_policy" "sensor_secret" {
  count = var.enable_phase2 ? 1 : 0
  name  = "read-db-password"
  role  = aws_iam_role.sensor[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = aws_secretsmanager_secret.db_password.arn
    }]
  })
}

resource "aws_iam_instance_profile" "sensor" {
  count = var.enable_phase2 ? 1 : 0
  name  = "${var.project_name}-sensor"
  role  = aws_iam_role.sensor[0].name
}

resource "aws_iam_role" "workload" {
  count              = var.enable_phase2 ? 1 : 0
  name               = "${var.project_name}-workload"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume[0].json
}

resource "aws_iam_role_policy_attachment" "workload_ssm" {
  count      = var.enable_phase2 ? 1 : 0
  role       = aws_iam_role.workload[0].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "workload" {
  count = var.enable_phase2 ? 1 : 0
  name  = "${var.project_name}-workload"
  role  = aws_iam_role.workload[0].name
}

# ---------------------------------------------------------------------------
# Security groups
# ---------------------------------------------------------------------------

# The sensor receives mirrored traffic as VXLAN/UDP 4789 from within the VPC.
# Nothing else reaches it inbound; it talks out to ECR, Secrets Manager and RDS.
resource "aws_security_group" "sensor" {
  count       = var.enable_phase2 ? 1 : 0
  name        = "${var.project_name}-sensor"
  description = "Sensor: inbound mirrored VXLAN only."
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "Mirrored traffic (VXLAN) from inside the VPC"
    from_port   = 4789
    to_port     = 4789
    protocol    = "udp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project_name}-sensor" }
}

# The workload needs no inbound (SSM is outbound); egress open so it can be
# driven and can reach the web server port from the mirror's point of view.
resource "aws_security_group" "workload" {
  count       = var.enable_phase2 ? 1 : 0
  name        = "${var.project_name}-workload"
  description = "Watched workload: no inbound; reached over SSM."
  vpc_id      = aws_vpc.main.id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.project_name}-workload" }
}

# ---------------------------------------------------------------------------
# Instances
# ---------------------------------------------------------------------------

resource "aws_instance" "sensor" {
  count                  = var.enable_phase2 ? 1 : 0
  ami                    = data.aws_ssm_parameter.al2023[0].value
  instance_type          = var.sensor_instance_type
  subnet_id              = aws_subnet.public[0].id
  vpc_security_group_ids = [aws_security_group.sensor[0].id]
  iam_instance_profile   = aws_iam_instance_profile.sensor[0].name

  user_data = templatefile("${path.module}/templates/sensor_userdata.sh.tftpl", {
    region    = var.region
    registry  = split("/", aws_ecr_repository.app.repository_url)[0]
    image     = "${aws_ecr_repository.app.repository_url}:${var.sensor_image_tag}"
    db_secret = aws_secretsmanager_secret.db_password.arn
    db_host   = aws_db_instance.main.address
    db_name   = var.db_name
    db_user   = var.db_username
    vni       = var.vxlan_vni
  })

  metadata_options {
    http_tokens = "required" # IMDSv2 only
  }

  tags = { Name = "${var.project_name}-sensor" }
}

resource "aws_instance" "workload" {
  count                  = var.enable_phase2 ? 1 : 0
  ami                    = data.aws_ssm_parameter.al2023[0].value
  instance_type          = var.workload_instance_type
  subnet_id              = aws_subnet.public[0].id
  vpc_security_group_ids = [aws_security_group.workload[0].id]
  iam_instance_profile   = aws_iam_instance_profile.workload[0].name
  user_data              = file("${path.module}/templates/workload_userdata.sh.tftpl")

  metadata_options {
    http_tokens = "required"
  }

  tags = { Name = "${var.project_name}-workload" }
}
