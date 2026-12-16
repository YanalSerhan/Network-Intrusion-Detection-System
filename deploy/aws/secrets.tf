# Secrets live in Secrets Manager and are injected into the task at runtime,
# never baked into the image or the task definition's plaintext environment.
# The database password is generated here so it never exists in a tfvars file
# or a shell history; the API key is generated the same way and is what clients
# must send in X-API-Key (see docs/CREDENTIALS.md).

resource "random_password" "db" {
  length  = 32
  special = false # keep it URL- and shell-safe; 32 alnum chars is ample
}

resource "random_password" "api_key" {
  length  = 40
  special = false
}

resource "aws_secretsmanager_secret" "db_password" {
  name                    = "${var.project_name}/db-password"
  recovery_window_in_days = 0 # a demo stack should tear down cleanly
}

resource "aws_secretsmanager_secret_version" "db_password" {
  secret_id     = aws_secretsmanager_secret.db_password.id
  secret_string = random_password.db.result
}

resource "aws_secretsmanager_secret" "api_key" {
  name                    = "${var.project_name}/api-key"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "api_key" {
  secret_id     = aws_secretsmanager_secret.api_key.id
  secret_string = random_password.api_key.result
}
