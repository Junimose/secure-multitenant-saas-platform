TenantGuard: Secure Multi-Tenant SaaS Platform on Kubernetes

TenantGuard is a multi-tenant monitoring platform. Each customer (tenant) registers websites and APIs and gets uptime checks, TLS and security-header grading, webhook alerts and an audit log. Every tenant runs in its own Kubernetes namespace, with its own pod, volume and API key, so one tenant cannot see or reach another.

The project is built to show DevOps and DevSecOps practice end to end: infrastructure as code, GitOps, policy enforcement, automated security scanning and observability.

Problems it solves for Businesses/tenants: 

Need: Can another customer see my data?
Solutiion: Separate namespace, network policy, volume and API key per tenant

Need: Is my site or API up?
solution: Probes each URL on a schedule and records status, latency and history

Need: Is it configured securely?
Solution: Checks TLS version, certificate expiry and missing security headers, then grades it A to F

Need: Will I be told when it breaks?
Solution: Sends a webhook when a monitor changes status

Need: Who did what?
Solution: Keeps an audit log of key creation, rotation and monitor changes 

![Architecture](docs/architecture.png)

Key features

Tenant isolation

Namespace per tenant, created with the label tenantguard.io/managed: "true".
Kyverno names, validates and automatically generates a ResourceQuota, a LimitRange and four NetworkPolicies (default deny, same namespace, DNS, public internet only) for every tenant namespace.
Cross-tenant traffic was tested and blocked on both Minikube (Calico) and EKS (VPC CNI network policy).

Hardened workloads

Non-root user, read-only root filesystem, dropped capabilities, resource limits and health probes.
Kyverno workload policies enforce non-root, no privilege escalation, dropped capabilities, resource limits and no latest image tag.

Application security

SSRF protection: probe targets and every redirect hop are checked, and private, loopback and metadata addresses are refused.
Security headers on every response (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Cross-Origin-Resource-Policy).
API keys are stored as SHA-256 hashes and are scoped to one namespace.

Delivery and operations

GitHub Actions pipeline on every push.
Argo CD syncs each tenant from gitops/ with automated sync, prune and self-heal.
Persistent storage per tenant (PVC), so data survives pod restarts.
Prometheus and Grafana dashboards per namespace, and a PrometheusRule alert for tenant availability.
Terraform modules for AWS (network and cluster).

CI/CD SECURITY PIPELINE
Job: test
Tool:  pytest
Checks: Authentication, namespace scoping, monitor lifecycle, SSRF helpers

Job:   SAST
Tool:	Semgrep
Checks: Insecure patterns in the application code

Job:  secrets
Tool: Gitleaks
Checks: Credentials in the full git history

Job: scan-and-build
Tool: Docker, Trivy
Checks: Image vulnerabilities and Dockerfile and manifest misconfigurations

Job: DAST
Tool: OWASP ZAP
Checks: API scan against the running container (report only)

Pipeline Results:

Trivy found 10 fixable HIGH vulnerabilities (7 in OS packages, 3 in Starlette). After patching, the rescan reported 0.
ZAP's two Low alerts (missing headers) were cleared with a security-headers middleware.
9 pytest tests pass.

Repository layout
app/                  FastAPI application and requirements
tests/                pytest suite
k8s/                  Dockerfile, deployment, service, PVC, tenant-isolation baseline
gitops/               Per-tenant manifests and Argo CD Applications
policies/             Kyverno policies and Trivy configuration
monitoring/           PrometheusRule alerts
terraform/            AWS infrastructure (root plus network and cluster modules)
docs/                 Architecture notes and network test manifests
.github/workflows/    CI pipeline

Prerequisites: Docker, Minikube, kubectl, Helm.
# 1. Start the cluster with a CNI that enforces network policies
minikube start --cni=calico

# 2. Build the image and load it into the cluster
docker build -f .\k8s\Dockerfile -t tenantguard:local .
minikube image load tenantguard:local

# 3. Install Kyverno, then apply the policies
helm install kyverno oci://ghcr.io/kyverno/charts/kyverno --version 3.3.4 -n kyverno --create-namespace
kubectl apply -f .\policies\kyverno.yaml
kubectl apply -f .\policies\kyverno-workload.yaml

# 4. Onboard a tenant: the label makes Kyverno generate its isolation objects
@"
apiVersion: v1
kind: Namespace
metadata:
  name: tenant-acme
  labels:
    tenantguard.io/managed: "true"
"@ | kubectl apply -f -

# 5. Deploy the application into the tenant
kubectl apply -n tenant-acme -f .\k8s\pvc.yaml
kubectl apply -n tenant-acme -f .\k8s\deployment.yaml
kubectl apply -n tenant-acme -f .\k8s\service.yaml

# 6. Reach the API
kubectl port-forward svc/tenantguard-api 8001:8000 -n tenant-acme

AWS deployment (Terraform)
cd terraform
terraform init
terraform plan -out tfplan
terraform apply tfplan

This builds a VPC, an EKS cluster with IMDSv2 enforced on the nodes, an ECR repository, the EBS CSI driver (through an IAM role for service accounts) and the VPC CNI add-on with network policy enforcement on. The plan creates 26 resources.

EKS bills by the hour. Run terraform destroy when you finish, then check for leftover EBS volumes, NAT gateways and Elastic IPs.

Limitations and next steps
Each tenant runs one replica with SQLite on its own volume. There is no autoscaling and no managed database yet. RDS with per-tenant schemas would be the production upgrade.
ZAP runs in report-only mode, so findings do not fail the build.
The dashboard in app/main.py is an unfinished placeholder and is not served.
The application has no /metrics endpoint or rate limiting yet, so tenant-level abuse detection is not built.
The defenses are layered and reduce risk, but they do not guarantee 100% security.

Author:
Ettah Moses, Cloud and DevOps engineer, Calabar, Nigeria. GitHub | LinkedIn | ettahmoses2@gmail.com
