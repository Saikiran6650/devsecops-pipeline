# IAM and instance identity policies.
#
# The rules here target the two failure modes that actually cause cloud compromise:
# permissions far wider than the workload needs, and credentials that can be read by
# anything that achieves server-side request forgery.

package terraform.identity

import data.lib.plan
import rego.v1

# --- IAM-001: no wildcard action on a wildcard resource --------------------
#
# `"Action": "*"` with `"Resource": "*"` is administrator access spelled differently, and
# it usually arrives as "we'll narrow it later".

deny contains msg if {
	some kind in {"aws_iam_policy", "aws_iam_role_policy"}
	some r in plan.resources(kind)
	not plan.has_exception(r, "IAM-001")

	doc := json.unmarshal(plan.after(r).policy)
	some statement in doc.Statement
	statement.Effect == "Allow"

	has_wildcard(statement.Action)
	has_wildcard(statement.Resource)

	msg := sprintf(
		"IAM-001 %s allows Action '*' on Resource '*'. Scope at least one of them.",
		[plan.address(r)],
	)
}

has_wildcard(value) if value == "*"

has_wildcard(value) if {
	is_array(value)
	"*" in value
}

# --- IAM-002: administrator access must be deliberate ----------------------

deny contains msg if {
	some r in plan.resources("aws_iam_role_policy_attachment")
	not plan.has_exception(r, "IAM-002")
	plan.after(r).policy_arn == "arn:aws:iam::aws:policy/AdministratorAccess"

	msg := sprintf(
		"IAM-002 %s attaches AdministratorAccess. If a role genuinely needs it, record an exception with a justification and an expiry.",
		[plan.address(r)],
	)
}

# --- IAM-003: privilege escalation via iam:* -------------------------------
#
# A role that can create roles and attach policies can grant itself anything, which makes
# every other permission boundary decorative.

escalation_actions := {
	"iam:*",
	"iam:CreateRole",
	"iam:AttachRolePolicy",
	"iam:PutRolePolicy",
	"iam:CreatePolicyVersion",
	"iam:SetDefaultPolicyVersion",
	"iam:PassRole",
	"iam:UpdateAssumeRolePolicy",
	"sts:AssumeRole",
}

warn contains msg if {
	some kind in {"aws_iam_policy", "aws_iam_role_policy"}
	some r in plan.resources(kind)

	doc := json.unmarshal(plan.after(r).policy)
	some statement in doc.Statement
	statement.Effect == "Allow"

	actions := to_array(statement.Action)
	some action in actions
	action in escalation_actions
	has_wildcard(statement.Resource)

	msg := sprintf(
		"IAM-003 %s allows %s on all resources, which permits privilege escalation. Scope the resource.",
		[plan.address(r), action],
	)
}

to_array(value) := [value] if is_string(value)

to_array(value) := value if is_array(value)

# --- IAM-004: cross-account trust needs an external id ---------------------

deny contains msg if {
	some r in plan.resources("aws_iam_role")
	not plan.has_exception(r, "IAM-004")

	doc := json.unmarshal(plan.after(r).assume_role_policy)
	some statement in doc.Statement
	statement.Effect == "Allow"

	principal := statement.Principal.AWS
	is_cross_account(principal)
	not statement.Condition.StringEquals["sts:ExternalId"]

	msg := sprintf(
		"IAM-004 %s trusts an external AWS principal without an sts:ExternalId condition. Knowing the role ARN would then be enough to assume it.",
		[plan.address(r)],
	)
}

is_cross_account(principal) if {
	is_string(principal)
	principal == "*"
}

is_cross_account(principal) if {
	is_array(principal)
	"*" in principal
}

# --- IAM-005: OIDC trust must pin the subject ------------------------------
#
# The single most common IRSA and GitHub Actions misconfiguration. A `StringLike` on `sub`
# with a wildcard lets every service account in the cluster — or every branch and every
# fork's pull request — assume the role.

deny contains msg if {
	some r in plan.resources("aws_iam_role")
	not plan.has_exception(r, "IAM-005")

	doc := json.unmarshal(plan.after(r).assume_role_policy)
	some statement in doc.Statement
	statement.Action == "sts:AssumeRoleWithWebIdentity"

	some key, value in statement.Condition.StringLike
	endswith(key, ":sub")
	contains_wildcard(value)

	msg := sprintf(
		"IAM-005 %s uses StringLike with a wildcard on the OIDC subject claim (%s). Use StringEquals and name the exact subjects.",
		[plan.address(r), key],
	)
}

# An OIDC trust with no subject condition at all is worse than a wildcard: it can be
# assumed by every identity the provider issues.
deny contains msg if {
	some r in plan.resources("aws_iam_role")
	not plan.has_exception(r, "IAM-005")

	doc := json.unmarshal(plan.after(r).assume_role_policy)
	some statement in doc.Statement
	statement.Action == "sts:AssumeRoleWithWebIdentity"

	not has_subject_condition(statement)

	msg := sprintf(
		"IAM-005 %s federates web identity with no condition on the subject claim. Any identity this provider issues could assume it.",
		[plan.address(r)],
	)
}

has_subject_condition(statement) if {
	some key, _ in statement.Condition.StringEquals
	endswith(key, ":sub")
}

has_subject_condition(statement) if {
	some key, _ in statement.Condition.StringLike
	endswith(key, ":sub")
}

contains_wildcard(value) if {
	is_string(value)
	contains(value, "*")
}

contains_wildcard(value) if {
	is_array(value)
	some v in value
	contains(v, "*")
}

# --- EC2-001: IMDSv2 required ----------------------------------------------
#
# IMDSv1 answers an unauthenticated GET, so any SSRF in the application can read the
# instance's IAM credentials. This is the vulnerability behind the 2019 Capital One breach.

deny contains msg if {
	some r in plan.resources("aws_launch_template")
	not plan.has_exception(r, "EC2-001")

	some options in plan.after(r).metadata_options
	options.http_tokens != "required"

	msg := sprintf(
		"EC2-001 %s does not require IMDSv2. With IMDSv1 enabled, an SSRF in the application can read the instance role's credentials.",
		[plan.address(r)],
	)
}

# A launch template with no metadata_options at all inherits the account default, which
# may still permit IMDSv1. Silence is not the same as a correct setting.
deny contains msg if {
	some r in plan.resources("aws_launch_template")
	not plan.has_exception(r, "EC2-001")
	not plan.after(r).metadata_options

	msg := sprintf(
		"EC2-001 %s declares no metadata_options, so it inherits the account default. Set http_tokens = \"required\" explicitly.",
		[plan.address(r)],
	)
}

warn contains msg if {
	some r in plan.resources("aws_launch_template")
	some options in plan.after(r).metadata_options
	options.http_put_response_hop_limit > 1

	msg := sprintf(
		"EC2-002 %s allows an IMDS hop limit above 1, so a container on the host can reach instance metadata.",
		[plan.address(r)],
	)
}
