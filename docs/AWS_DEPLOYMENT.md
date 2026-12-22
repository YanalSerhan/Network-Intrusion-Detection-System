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

[ARCHITECTURE.md](ARCHITECTURE.md#deployment) draws both phases together in
one picture; the two diagrams below are the same thing split along the line
this document is organised by, so you can read either phase on its own.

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

## Phase 2 — live detection

This turns the stack from a management surface into an IDS watching real cloud
traffic. It is **off by default** (`enable_phase2 = false`) because it adds
always-on EC2 cost; set it true to provision everything below.

> **Not verifiable without an apply.** Unlike Phase 1, this is live packet
> infrastructure — traffic mirroring, VXLAN decapsulation, raw-socket capture —
> that cannot be checked short of running it. The Terraform is written to AWS
> best practice and `plan`-clean by construction, but the first real run may
> need a round of tuning (the troubleshooting section is here for that reason).

### What it provisions

```mermaid
graph LR
    WL[workload EC2] -- traffic --> ENI[its ENI]
    ENI -- VPC Traffic Mirror session --> TGT[sensor ENI]
    TGT -- VXLAN / UDP 4789 --> VX[vxlan0 decap]
    VX --> SEN[sensor container]
    SEN -- alerts --> RDS[(RDS)]
    RDS --> DASH[dashboard]
```

- A **sensor EC2 instance** (Nitro) whose cloud-init builds a `vxlan0`
  interface to decapsulate mirrored packets, then runs the sensor container
  (`--network host`, `NET_RAW`/`NET_ADMIN` only) capturing on `vxlan0` and
  writing alerts to the same RDS the dashboard reads.
- A small **workload EC2 instance** — the thing being watched. A Fargate ENI
  cannot be a mirror source, so the demo needs a real instance; this one runs a
  web server for benign baseline traffic and ships `nmap`.
- A **VPC Traffic Mirror** filter, target (the sensor's ENI) and session
  (source: the workload's ENI). Both instances are reached over **SSM Session
  Manager** — no SSH keys, no inbound ports.

### Run it

Push an image first (the sensor pulls `:latest`, which the deploy workflow now
publishes), then:

```bash
cd deploy/aws
terraform apply -var enable_phase2=true    # review the plan; ~5 min
```

### See a detection

```bash
# 1. SSM into the workload (id from `terraform output workload_instance_id`)
aws ssm start-session --target <workload_instance_id>

# 2. Generate a scan the sensor will see (the exact line is an output):
sudo nmap -sS -p1-500 <sensor_private_ip>
```

Within a few seconds the sensor detects the port scan and writes it to RDS, and
it appears in the dashboard (view it through Swagger with the API key, or with
`api_auth_enabled = false`, as in "Seeing the dashboard with real data" above).

### Troubleshooting

Live mirroring has a few moving parts; if no alerts appear, work down this list
on the sensor host (`aws ssm start-session --target <sensor_instance_id>`):

- **Is traffic arriving?** `sudo tcpdump -ni vxlan0` should show the mirrored
  packets. If `vxlan0` is empty but `sudo tcpdump -ni any udp port 4789` shows
  VXLAN, the decap interface's VNI does not match the session — both are set by
  `var.vxlan_vni`.
- **Is the container capturing?** `docker logs sensor`. A permission error on
  the raw socket means this host's Docker did not grant the non-root user the
  added capabilities; add `--user root` to the `docker run` in
  `templates/sensor_userdata.sh.tftpl` and re-launch.
- **MTU.** Mirrored packets carry VXLAN overhead; if large packets are truncated
  the detectors still fire on the scan, but set `vxlan0`'s MTU below the
  underlay if you see drops.
- **Interface name.** The template derives the underlay from the default route;
  on a non-Nitro type it may differ. Nitro (t3+/m5+) is required anyway.

## Phase 3 — cloud-native findings (not built here)

Publish alerts to **AWS Security Hub** in ASFF format, or to an SNS topic, and
optionally correlate against **VPC Flow Logs** — so the findings reach the same
console as the rest of an account's security signal rather than living only in
this dashboard.
