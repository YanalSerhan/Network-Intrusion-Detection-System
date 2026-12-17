# Managed PostgreSQL. This is the backend the earlier database work made
# possible: the app reads DATABASE_HOST/PORT/NAME/USER/PASSWORD as components
# (see ecs.tf) and normalises the driver itself, so nothing here needs a
# hand-built connection URL. Not publicly accessible; reachable only from the
# service security group.

resource "aws_db_subnet_group" "main" {
  name       = "${var.project_name}-db"
  subnet_ids = aws_subnet.public[*].id
  tags       = { Name = "${var.project_name}-db" }
}

resource "aws_db_instance" "main" {
  identifier     = "${var.project_name}-db"
  engine         = "postgres"
  engine_version = "17"
  instance_class = var.db_instance_class

  allocated_storage = var.db_allocated_storage
  storage_type      = "gp3"
  storage_encrypted = true

  db_name  = var.db_name
  username = var.db_username
  password = random_password.db.result

  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.database.id]
  publicly_accessible    = false
  multi_az               = false # single-AZ for cost; flip for production

  backup_retention_period = var.db_backup_retention_period
  skip_final_snapshot     = true # a demo stack; set false and name a snapshot for real data
  deletion_protection     = false

  apply_immediately = true
}
