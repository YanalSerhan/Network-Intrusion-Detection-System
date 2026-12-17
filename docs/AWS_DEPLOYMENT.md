# Deploying to AWS

This is the cloud deployment for the API and dashboard: the service on ECS
Fargate behind a load balancer, backed by managed PostgreSQL, with secrets in
Secrets Manager and images shipped from GitHub Actions over OIDC. The
Terraform is in [`deploy/aws/`](../deploy/aws); the deploy workflow is
[`.github/workflows/deploy.yml`](../.github/workflows/deploy.yml).

> **Status.** The Terraform here is conventional and reviewed, but it has not
> been `terraform apply`-ed by its author — this repository was built in an
> environment with no AWS account and no Terraform binary. The real validation
> is `terraform plan` against your account, which reports exactly what it would
> create before it creates anything. Treat the first `plan` as the test.

## What it stands up

```mermaid
graph LR
    Dev[git push] --> GHA[GitHub Actions]
    GHA -->|OIDC, no stored keys| ECR[(ECR image)]
    GHA -->|update service| ECS[ECS Fargate: api]
    User[browser] --> ALB[Application Load Balancer]
    ALB --> ECS
    ECS --> RDS[(RDS PostgreSQL)]
    ECS --> SM[Secrets Manager]
    ECS --> CW[CloudWatch Logs]
```

- **ECS Fargate** runs `network-defender api`, which migrates the database on
  start and serves the REST API and the bundled dashboard.
- **An Application Load Balancer** fronts it, health-checking
  `/api/v1/health/live`.
- **RDS PostgreSQL** is the backend — reachable only from the service, never
  from the internet. The app is handed the database as components
  (`DATABASE_HOST/PORT/NAME/USER/PASSWORD`), which is why no connection URL is
  assembled by hand anywhere.
- **Secrets Manager** holds the database password and the API key, injected
  into the task at runtime; neither is ever in the image or in plaintext
  environment.
- **GitHub Actions** builds and deploys by assuming an IAM role through OIDC —
  there are no AWS access keys stored in the repository.

## What it does not do (by design, in Phase 1)

- **No packet sensor.** A passive sniffer needs raw packets, which in AWS means
  VPC Traffic Mirroring — that is Phase 2 (below). This phase is the
  management and query surface, not live detection.
- **No HTTPS.** The listener is HTTP on port 80. Real use wants an ACM
  certificate and a 443 listener, which needs a domain; left out so the stack
  stands up with nothing but an AWS account.
- **Public-subnet tasks.** The tasks run in public subnets with a locked-down
  security group (inbound only from the load balancer), so the stack needs no
  NAT gateway (~$32/month saved). For production, move the tasks to private
  subnets and add VPC endpoints for ECR, Secrets Manager and CloudWatch.

## Cost

The always-on pieces are one small Fargate task, a `db.t4g.micro` RDS instance,
and an ALB. The ALB is the largest fixed cost (~$16/month); Fargate and the
database at this size are a few dollars each. There is no NAT gateway. Tear the
whole stack down with `terraform destroy` when you are not demonstrating it.

## First deployment

```bash
cd deploy/aws
cp terraform.tfvars.example terraform.tfvars   # set github_repository
terraform init
terraform validate
terraform plan        # read this: it is the test this environment could not run
terraform apply
```

`apply` prints the outputs you need next:

- `deploy_role_arn` → set as a repository **variable** `AWS_DEPLOY_ROLE_ARN`
  (Settings → Secrets and variables → Actions → Variables). Read it with
  `terraform output -raw deploy_role_arn` and paste the bare ARN: the plain
  `terraform output` wraps strings in quotes, and a value stored as
  `"arn:aws:iam::...:role/..."` makes configure-aws-credentials reject it as a
  role name ("Source Account ID is needed..."). The variable must hold the ARN
  with no surrounding quotes.
- `ecr_repository_url`, `alb_url`.

Then deploy the first image: run the **deploy** workflow (Actions tab → deploy
→ Run workflow). It builds the image, pushes it to ECR, and rolls the service.
Until that first run the service has no image to pull and no healthy task —
that is expected. When it finishes, `alb_url` serves the dashboard.

## Seeing the dashboard with real data

A fresh stack has an empty database and no sensor, so the dashboard loads but
shows nothing. To populate it with real detections, run a **one-off task that
replays a bundled capture into the database** — the image ships the sample
captures at `/opt/samples/` for exactly this. It reuses the API task
definition, overriding only the command:

```powershell
# overrides.json — avoids shell-quoting the JSON
'{ "containerOverrides": [ { "name": "api", "command": ["replay","/opt/samples/tcp_port_scan.pcap"] } ] }' | Out-File -Encoding ascii overrides.json

aws ecs run-task `
  --cluster network-defender `
  --task-definition network-defender `
  --launch-type FARGATE `
  --overrides file://overrides.json `
  --network-configuration "awsvpcConfiguration={subnets=[$(terraform output -raw service_subnets_csv)],securityGroups=[$(terraform output -raw service_security_group)],assignPublicIp=ENABLED}"
```

The task starts, replays the capture (writing alerts to RDS), and exits.
Re-run it with a different file from `/opt/samples/` for more variety.

**One caveat about viewing it.** The dashboard authenticates with an API key
read from a `<meta>` tag that an authenticating proxy is expected to inject;
this phase has no such proxy, so with auth on (the default) the dashboard shows
"a valid X-API-Key header is required" even once data exists. Two honest ways
to see the seeded detections:

- **Keep auth on, view through Swagger.** Open `/docs`, click **Authorize**,
  paste the key (`aws secretsmanager get-secret-value --secret-id
  network-defender/api-key --query SecretString --output text`), and call
  `GET /api/v1/alerts`. The data is there, auth intact.
- **Deploy the demo open.** Set `api_auth_enabled = false` in
  `terraform.tfvars`, `apply`, re-deploy, and seed: the API runs without a key
  and the dashboard lights up fully. Only for a throwaway demo stack — the API
  is then public — never for one holding real data.

## How the OIDC trust works

The deploy role trusts GitHub's OIDC provider, but only for this repository:
the trust policy requires the token's `sub` to match
`repo:<owner>/<repo>:*`. So a workflow in any other repository — even one that
somehow learned the role ARN — cannot assume it. The workflow asks for an
`id-token`, exchanges it with AWS STS for short-lived credentials, and they
expire when the job ends. Nothing long-lived is stored.
`tests/unit/deployment/test_deploy_workflow.py` asserts the workflow keeps this
shape.

## Phase 2 — live detection (not built here)

To make this an IDS watching real cloud traffic rather than a management
surface, add the sensor:

1. Run the sensor container on an EC2 instance (Fargate cannot receive mirrored
   traffic).
2. Create a **VPC Traffic Mirror session** from the ENI of a workload you want
   watched to the sensor instance.
3. Mirrored packets arrive **VXLAN-encapsulated on UDP 4789**, so the sensor
   host needs a VXLAN interface to decapsulate before the capture layer sees
   them. That decapsulated interface is what `capture.interface` points at.

## Phase 3 — cloud-native findings (not built here)

Publish alerts to **AWS Security Hub** in ASFF format, or to an SNS topic, and
optionally correlate against **VPC Flow Logs** — so the findings reach the same
console as the rest of an account's security signal rather than living only in
this dashboard.
