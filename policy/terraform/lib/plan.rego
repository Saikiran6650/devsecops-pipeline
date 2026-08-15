# Shared helpers for evaluating `terraform show -json tfplan` output.
#
# Policies here run against a PLAN, not against HCL source. That distinction is the whole
# reason this repository exists.
#
# A linter reads the source and sees `encrypted = var.encrypt_volumes`. It cannot tell you
# what that evaluates to, so it either guesses or stays silent. A plan has already resolved
# every variable, every local, every `for_each` and every module boundary — so a policy over
# a plan is checking what will actually be created, not what someone wrote.
#
# The cost is that policy evaluation needs credentials to produce the plan. That is why this
# runs after `terraform plan` in the pipeline, using the same read-only role.

package lib.plan

import rego.v1

# Resources being created or updated. Deletions are excluded: a resource on its way out
# does not need to satisfy a policy about how it should be configured, and flagging it
# would make deleting a non-compliant resource impossible without an exception.
resources(kind) := [r |
	some r in input.resource_changes
	r.type == kind
	actions := r.change.actions
	some action in actions
	action in {"create", "update"}
]

# The post-change state of a resource.
after(r) := r.change.after

# Terraform reports unknown values (anything resolved at apply time) as null in `after`,
# with a parallel `after_unknown` structure marking which keys are unknown.
#
# This matters for correctness. If a bucket's `versioning` is unknown at plan time, a naive
# `after.versioning == true` check fails and the policy reports a violation that may not be
# real. Treating unknown as "cannot determine" and reporting it separately is honest;
# treating it as a violation produces false positives that get the policy disabled.
is_unknown(r, key) if {
	r.change.after_unknown[key] == true
}

is_unknown(r, key) if {
	r.change.after[key] == null
	not r.change.after_unknown[key] == false
}

# A value is known and equal to the expected value.
known_equals(r, key, expected) if {
	not is_unknown(r, key)
	after(r)[key] == expected
}

# Human-readable address for a message, e.g. module.app.aws_s3_bucket.assets
address(r) := r.address

# Does a resource carry an exception for this rule?
#
# Exceptions live in exceptions.yaml, are validated by scripts/check_exceptions.py, and
# expire. The expiry is what stops "temporary" from meaning "forever" — see docs/exceptions.md.
has_exception(r, rule_id) if {
	some e in input.exceptions
	e.rule == rule_id
	glob.match(e.resource, ["."], address(r))
}

# CIDR blocks that mean "the entire internet".
world := {"0.0.0.0/0", "::/0"}

# Ports that should never be reachable from the internet. Not an exhaustive list —
# an exhaustive list is impossible — but these are the ones that show up in real incidents.
sensitive_ports := {
	22, # SSH
	23, # telnet
	135, # RPC
	445, # SMB
	1433, # MSSQL
	1521, # Oracle
	3306, # MySQL
	3389, # RDP
	5432, # PostgreSQL
	5984, # CouchDB
	6379, # Redis
	9200, # Elasticsearch
	11211, # memcached
	27017, # MongoDB
}
