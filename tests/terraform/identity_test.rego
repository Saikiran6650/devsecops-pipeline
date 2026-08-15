package terraform.identity_test

import data.terraform.identity
import rego.v1

policy_resource(address, doc) := {
	"address": address,
	"type": "aws_iam_role_policy",
	"change": {
		"actions": ["create"],
		"after": {"policy": json.marshal(doc)},
		"after_unknown": {},
	},
}

role_resource(address, trust) := {
	"address": address,
	"type": "aws_iam_role",
	"change": {
		"actions": ["create"],
		"after": {"assume_role_policy": json.marshal(trust)},
		"after_unknown": {},
	},
}

launch_template(address, after) := {
	"address": address,
	"type": "aws_launch_template",
	"change": {"actions": ["create"], "after": after, "after_unknown": {}},
}

# --- IAM-001 ---------------------------------------------------------------

test_wildcard_action_on_wildcard_resource_is_denied if {
	result := identity.deny with input as {
		"resource_changes": [policy_resource("aws_iam_role_policy.admin", {"Statement": [{
			"Effect": "Allow",
			"Action": "*",
			"Resource": "*",
		}]})],
		"exceptions": [],
	}
	count(result) == 1
}

test_wildcard_action_on_scoped_resource_is_allowed if {
	# Broad actions on one bucket is a normal, defensible policy.
	result := identity.deny with input as {
		"resource_changes": [policy_resource("aws_iam_role_policy.bucket", {"Statement": [{
			"Effect": "Allow",
			"Action": "*",
			"Resource": "arn:aws:s3:::my-bucket/*",
		}]})],
		"exceptions": [],
	}
	count(result) == 0
}

test_scoped_actions_on_wildcard_resource_is_allowed if {
	# Describe-style calls frequently cannot be resource-scoped at all.
	result := identity.deny with input as {
		"resource_changes": [policy_resource("aws_iam_role_policy.describe", {"Statement": [{
			"Effect": "Allow",
			"Action": ["ec2:DescribeInstances"],
			"Resource": "*",
		}]})],
		"exceptions": [],
	}
	count(result) == 0
}

test_wildcard_inside_an_action_array_is_denied if {
	result := identity.deny with input as {
		"resource_changes": [policy_resource("aws_iam_role_policy.mixed", {"Statement": [{
			"Effect": "Allow",
			"Action": ["s3:GetObject", "*"],
			"Resource": ["*"],
		}]})],
		"exceptions": [],
	}
	count(result) == 1
}

test_deny_statements_are_not_flagged if {
	# A Deny on everything is a guardrail, not a grant.
	result := identity.deny with input as {
		"resource_changes": [policy_resource("aws_iam_role_policy.guardrail", {"Statement": [{
			"Effect": "Deny",
			"Action": "*",
			"Resource": "*",
		}]})],
		"exceptions": [],
	}
	count(result) == 0
}

# --- IAM-005 ---------------------------------------------------------------

test_oidc_trust_with_wildcard_subject_is_denied if {
	# The single most common IRSA misconfiguration: every service account in the cluster
	# can assume the role.
	result := identity.deny with input as {
		"resource_changes": [role_resource("aws_iam_role.irsa", {"Statement": [{
			"Effect": "Allow",
			"Action": "sts:AssumeRoleWithWebIdentity",
			"Condition": {"StringLike": {"oidc.eks.us-east-1.amazonaws.com/id/ABC:sub": "system:serviceaccount:*"}},
		}]})],
		"exceptions": [],
	}
	count(result) == 1
}

test_oidc_trust_with_exact_subject_is_allowed if {
	result := identity.deny with input as {
		"resource_changes": [role_resource("aws_iam_role.irsa", {"Statement": [{
			"Effect": "Allow",
			"Action": "sts:AssumeRoleWithWebIdentity",
			"Condition": {"StringEquals": {"oidc.eks.us-east-1.amazonaws.com/id/ABC:sub": "system:serviceaccount:prod:orders"}},
		}]})],
		"exceptions": [],
	}
	count(result) == 0
}

test_oidc_trust_with_no_subject_condition_is_denied if {
	# Worse than a wildcard: assumable by every identity the provider issues.
	result := identity.deny with input as {
		"resource_changes": [role_resource("aws_iam_role.open", {"Statement": [{
			"Effect": "Allow",
			"Action": "sts:AssumeRoleWithWebIdentity",
			"Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}},
		}]})],
		"exceptions": [],
	}
	count(result) == 1
}

# --- EC2-001 ---------------------------------------------------------------

test_imdsv1_permitted_is_denied if {
	result := identity.deny with input as {
		"resource_changes": [launch_template("aws_launch_template.app", {"metadata_options": [{
			"http_tokens": "optional",
			"http_put_response_hop_limit": 1,
		}]})],
		"exceptions": [],
	}
	count(result) == 1
}

test_imdsv2_required_is_allowed if {
	result := identity.deny with input as {
		"resource_changes": [launch_template("aws_launch_template.app", {"metadata_options": [{
			"http_tokens": "required",
			"http_put_response_hop_limit": 1,
		}]})],
		"exceptions": [],
	}
	count(result) == 0
}

test_absent_metadata_options_is_denied if {
	# Inheriting the account default is not the same as setting it correctly.
	result := identity.deny with input as {
		"resource_changes": [launch_template("aws_launch_template.app", {"instance_type": "t3.small"})],
		"exceptions": [],
	}
	count(result) == 1
}

test_hop_limit_above_one_warns if {
	result := identity.warn with input as {
		"resource_changes": [launch_template("aws_launch_template.app", {"metadata_options": [{
			"http_tokens": "required",
			"http_put_response_hop_limit": 2,
		}]})],
		"exceptions": [],
	}
	count(result) == 1
}
