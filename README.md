# devsecops-pipeline

Policy-as-code for this portfolio: OPA/Rego rules evaluated against Terraform **plans**,
Kyverno policies enforced at Kubernetes **admission**, and an exception register that
expires.

Consumed by `terraform-aws-network-foundation`, `terraform-aws-three-tier-app`,
`terraform-modules-library` and (later) `gitops-argocd-platform`.

## Problem

This portfolio's own audit found a private key and a Terraform state file committed to a
public repository, alongside a security group opening RDP to `0.0.0.0/0`. Nothing caught
either one, because nothing was looking.

Adding scanners is the obvious response and only half an answer. Scanners produce findings;
findings produce a backlog; a backlog nobody can clear produces the habit of ignoring red.
The harder half is deciding **which findings block a merge**, **who can waive one**, and
**how a waiver stops being permanent**.

## Objective

Three things, in order of how much they matter:

1. **Policies that check what will actually exist**, not what someone wrote.
2. **Enforcement at more than one layer** — pipeline gates catch what is merged, admission
   control catches what runs regardless of how it arrived.
3. **An exception process with teeth**: owned, justified, approved by someone else, and
   automatically expiring.

## Why policies run against a plan, not against HCL

A linter reading source sees `encrypted = var.encrypt_volumes` and cannot tell you what that
evaluates to. It either guesses or stays silent — and a security control that stays silent
is worse than none, because it creates confidence it has not earned.

`terraform show -json tfplan` has already resolved every variable, local, `for_each` and
module boundary. A policy over a plan checks the resource that is about to be created.

The cost is real: producing a plan needs credentials, so policy evaluation runs *after*
`terraform plan` using the same read-only OIDC role. That is a worthwhile trade for
correctness, and it is why this repository does not simply wrap `tfsec`.

Unknown values are handled explicitly. A value Terraform cannot resolve until apply is
reported as "cannot determine" rather than as a violation — treating unknown as failure
produces false positives, and false positives are how a policy gets disabled.

## Repository structure

```
policy/
  terraform/
    lib/plan.rego          Plan-parsing helpers, unknown-value handling, exception matching
    network.rego           SG-001..003, LB-001..002, NET-001
    data_protection.rego   RDS-001..007, S3-001..004, EBS-001..002
    identity.rego          IAM-001..005, EC2-001..002
  kubernetes/
    pod-security.yaml      Non-root, no escalation, resources, probes, read-only FS, caps
    supply-chain.yaml      Signature verification, registry allowlist, labels, service account
  exceptions.yaml          The exception register
scripts/
  check_exceptions.py      Validates the register, enforces expiry, emits policy input
tests/
  terraform/*_test.rego    Rego unit tests (opa test)
  kubernetes/              Kyverno CLI test with compliant and non-compliant fixtures
  test_check_exceptions.py Tests for the validator (unittest, stdlib only)
```

## Policy catalogue

| ID | Severity | What it prevents |
|---|---|---|
| SG-001 | deny | A sensitive port (22, 3389, 5432, 3306, 6379, 27017, …) reachable from `0.0.0.0/0` or `::/0`. Catches wide port ranges, not just exact matches. |
| SG-002 | warn | Inline `ingress {}` blocks, which make every rule change rewrite the whole ruleset. |
| SG-003 | deny | Security group rules with no description — the ones nobody ever feels safe deleting. |
| LB-001 | deny | A plaintext HTTP listener that forwards rather than redirecting. |
| LB-002 | deny | TLS policies permitting TLS 1.0 or 1.1. |
| NET-001 | warn | Application instances requesting a public IP. |
| RDS-001 | deny | Unencrypted database. Cannot be fixed in place — needs snapshot, restore, cutover. |
| RDS-002 | deny | `publicly_accessible = true`. |
| RDS-003 | deny | Backups disabled, which also disables point-in-time recovery. |
| RDS-004 | deny | Production skipping the final snapshot. |
| RDS-005 | deny | Production single-AZ. |
| RDS-006 | deny | Production without deletion protection. |
| RDS-007 | deny | A master password supplied through Terraform, so written to state in plaintext. |
| S3-001 | deny | Any of the four public access block settings left false. |
| S3-002/003 | deny | A bucket with no public access block or no encryption configuration. |
| S3-004 | warn | A bucket with no versioning. |
| EBS-001/002 | deny | Unencrypted volumes or block device mappings. |
| IAM-001 | deny | `Action: "*"` on `Resource: "*"`. |
| IAM-002 | deny | `AdministratorAccess` attached without an exception. |
| IAM-003 | warn | `iam:PassRole`, `iam:CreateRole` and similar on all resources — privilege escalation. |
| IAM-004 | deny | Cross-account trust with no `sts:ExternalId`. |
| IAM-005 | deny | An OIDC trust using `StringLike` with a wildcard subject, or no subject condition at all. |
| EC2-001 | deny | IMDSv2 not required. This is the Capital One breach vector. |
| EC2-002 | warn | IMDS hop limit above 1, letting a container on the host reach instance metadata. |

Kubernetes policies are listed in `policy/kubernetes/`, each carrying a
`policies.kyverno.io/description` explaining what it prevents.

## Exceptions

Every security control eventually meets a case it cannot accommodate. The failure mode is
not the exception — it is the *permanent temporary* exception: added during an incident,
intended to last a sprint, still present three years later with nobody left who remembers why.

Rules, enforced by `scripts/check_exceptions.py` and by CI:

- **90 days maximum.** Longer is not an exception, it is a decision to accept the risk
  permanently — which should be a policy change argued on its merits.
- **Real justification**, at least 30 characters, saying why the control cannot be satisfied
  *and* what compensates for it.
- **`approved_by` must differ from `owner`.** Self-approval makes the field decorative.
- **Expiry removes the waiver from policy input**, not just from the report. Once the date
  passes the finding comes back, so an ignored red build cannot quietly keep the exemption
  alive.
- **The CI job runs weekly on a schedule**, because an exception expires on a date, not on a
  commit.

Adding one is a pull request. The diff is the audit trail.

## Usage

### In a Terraform pipeline

```bash
terraform plan -out=tfplan
terraform show -json tfplan > plan.json

python3 scripts/check_exceptions.py policy/exceptions.yaml --emit-json exceptions.json

# Merge the plan and active exceptions into one document for the policy to evaluate
jq -s '.[0] * .[1]' plan.json exceptions.json > policy-input.json

conftest test --policy policy/terraform --data policy-input.json policy-input.json
```

### In a cluster

```bash
kubectl apply -f policy/kubernetes/
kubectl get policyreport -A          # what would fail, before switching to Enforce
```

Every Kyverno policy ships in **`Audit`** mode. Switching to `Enforce` across an existing
cluster without looking first breaks something at the worst possible moment and burns the
credibility of the whole exercise. Each policy names what to check before flipping it.

## Design decisions

**Deny versus warn is a deliberate split.** `deny` is for findings that are both serious and
actionable by the repository being scanned. `warn` is for things worth knowing that may have
a legitimate answer. A gate nobody can satisfy teaches people to ignore red, and then they
ignore it everywhere.

**Every rule has an ID.** `SG-001` is greppable, referenceable in an exception, and stable
across message rewording. Findings that can only be identified by their prose cannot be
waived precisely.

**Messages say what to do.** "SG-001 … opens port 3389 to 0.0.0.0/0. Use Session Manager for
administrative access, or restrict to a known CIDR." A finding that only states the problem
generates a support question.

**Policies have unit tests, including negative cases.** A policy that matches nothing looks
identical to a policy everything satisfies: both report zero violations. The Rego tests and
the Kyverno fixtures both assert failure as well as success.

**Signature verification closes the loop on the build pipeline.** `container-build.yml` in
`github-actions-reusable-workflows` signs images keylessly with cosign. Signing is an
expensive no-op unless something later refuses unsigned images —
`verify-image-signature` is that something, and it pins the exact workflow identity
permitted to publish rather than accepting any signature.

**`mutateDigest: true` on the verification policy.** Without it, the signature is checked
against whatever the tag pointed at during admission, and the kubelet is then free to pull
something else.

**`failurePolicy: Fail` on signature verification.** A verification outage must not become
an open door. This is a genuine availability trade-off, taken deliberately: the alternative
is that breaking the webhook is a complete bypass.

## Validation performed

Executed in the authoring environment:

- **25/25 unit tests pass** for `check_exceptions.py` (`python3 -m unittest discover -s tests -t .`),
  covering expiry boundaries, self-approval, duration limits, duplicate ids, malformed dates
  and every exit code.
- All YAML documents parse, including multi-document Kyverno files.
- The register itself validates clean.

**Not executed** — no binary was available offline, and no results are claimed:

- `opa test policy tests` — the Rego unit tests are written but have not been run.
- `opa check --strict` and `opa fmt`.
- `kyverno validate` and `kyverno test`.
- Any application against a real cluster or AWS account.

CI runs all of the above. Treat the Rego and Kyverno policies as unverified until the first
green run.

## Known limitations

- **Rego policies are untested in execution.** See above. This is the largest gap in the
  repository and the first thing the first CI run will resolve.
- **Terraform policies need a plan, so they need credentials.** They cannot run on a fork's
  pull request, which is a real coverage gap for an open-source consumer. Mitigated by the
  static scanners in `security-scan.yml`, which do run on forks.
- **The S3 companion-resource check matches by module path**, so a bucket and its settings
  declared in different modules produce a false positive.
- **No CIS or NIST mapping.** Useful for audit conversations, absent here.
- **Kyverno policies are all `Audit`.** They enforce nothing until deliberately switched,
  which is correct for adoption and means they are not yet protecting anything.

## License

MIT — see [LICENSE](LICENSE).
