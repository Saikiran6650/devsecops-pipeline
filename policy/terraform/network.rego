# Network exposure policies.
#
# These exist because of a real finding in this portfolio's own audit: an earlier repository
# opened RDP (3389) to 0.0.0.0/0 and committed a private key alongside it. The scanner that
# should have caught it did not exist. This is that scanner.

package terraform.network

import data.lib.plan
import rego.v1

# --- SG-001: no sensitive port open to the world ---------------------------

deny contains msg if {
	some r in plan.resources("aws_vpc_security_group_ingress_rule")
	not plan.has_exception(r, "SG-001")

	after := plan.after(r)
	after.cidr_ipv4 in plan.world

	port := after.from_port
	port in plan.sensitive_ports

	msg := sprintf(
		"SG-001 %s opens port %d to %s. Sensitive ports must never be reachable from the internet. Use Session Manager for administrative access, or restrict to a known CIDR.",
		[plan.address(r), port, after.cidr_ipv4],
	)
}

# A rule can span a port range. `from_port = 0, to_port = 65535` is the classic
# "allow everything" that a single-port check would miss entirely.
deny contains msg if {
	some r in plan.resources("aws_vpc_security_group_ingress_rule")
	not plan.has_exception(r, "SG-001")

	after := plan.after(r)
	after.cidr_ipv4 in plan.world

	some port in plan.sensitive_ports
	after.from_port <= port
	after.to_port >= port
	after.from_port != after.to_port

	msg := sprintf(
		"SG-001 %s opens port range %d-%d to %s, which includes sensitive port %d.",
		[plan.address(r), after.from_port, after.to_port, after.cidr_ipv4, port],
	)
}

# --- SG-002: legacy inline security group rules ----------------------------
#
# Not a security hole by itself, but inline `ingress {}` blocks make the security group the
# sole owner of its ruleset: every rule change rewrites the whole group, and a diff shows the
# entire ruleset rather than the one rule that moved. On a security group that is the
# difference between a reviewable change and one nobody reads.

warn contains msg if {
	some r in plan.resources("aws_security_group")
	after := plan.after(r)
	count(after.ingress) > 0

	msg := sprintf(
		"SG-002 %s uses inline ingress blocks. Prefer aws_vpc_security_group_ingress_rule so a single rule can be added or removed as its own plan entry.",
		[plan.address(r)],
	)
}

# --- SG-003: every rule needs a description --------------------------------
#
# An undocumented rule is one nobody will ever feel safe deleting, so rulesets only ever
# grow. Requiring a description at creation is far cheaper than archaeology later.

deny contains msg if {
	some kind in {"aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"}
	some r in plan.resources(kind)
	not plan.has_exception(r, "SG-003")

	after := plan.after(r)
	not after.description

	msg := sprintf(
		"SG-003 %s has no description. State what this rule is for and why.",
		[plan.address(r)],
	)
}

# --- LB-001: no plaintext listener on an internet-facing load balancer ------

deny contains msg if {
	some r in plan.resources("aws_lb_listener")
	not plan.has_exception(r, "LB-001")

	after := plan.after(r)
	after.protocol == "HTTP"

	# A redirect action on port 80 is the correct pattern, not a violation.
	some action in after.default_action
	action.type != "redirect"

	msg := sprintf(
		"LB-001 %s serves plaintext HTTP and forwards rather than redirecting. Terminate TLS and redirect port 80 to 443.",
		[plan.address(r)],
	)
}

# --- LB-002: modern TLS policy ---------------------------------------------

deprecated_ssl_policies := {
	"ELBSecurityPolicy-2015-05",
	"ELBSecurityPolicy-2016-08",
	"ELBSecurityPolicy-TLS-1-0-2015-04",
	"ELBSecurityPolicy-TLS-1-1-2017-01",
}

deny contains msg if {
	some r in plan.resources("aws_lb_listener")
	not plan.has_exception(r, "LB-002")

	after := plan.after(r)
	after.ssl_policy in deprecated_ssl_policies

	msg := sprintf(
		"LB-002 %s uses TLS policy %s, which permits TLS 1.0 or 1.1. Use ELBSecurityPolicy-TLS13-1-2-2021-06 or later.",
		[plan.address(r), after.ssl_policy],
	)
}

# --- NET-001: no public IP on instances in a private tier ------------------

warn contains msg if {
	some r in plan.resources("aws_instance")
	after := plan.after(r)
	after.associate_public_ip_address == true

	msg := sprintf(
		"NET-001 %s requests a public IP. Application instances belong in private subnets behind a load balancer.",
		[plan.address(r)],
	)
}
