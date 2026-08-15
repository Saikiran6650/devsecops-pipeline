# Unit tests for the network policies.
#
# Policies are code, and a policy with no tests is a policy that silently stops matching
# after a provider schema change. Each test names the specific behaviour it protects.
#
# Run with: opa test policy tests -v

package terraform.network_test

import data.terraform.network
import rego.v1

# --- fixtures --------------------------------------------------------------

ingress_rule(address, port, cidr) := {
	"address": address,
	"type": "aws_vpc_security_group_ingress_rule",
	"change": {
		"actions": ["create"],
		"after": {
			"from_port": port,
			"to_port": port,
			"cidr_ipv4": cidr,
			"description": "test rule",
		},
		"after_unknown": {},
	},
}

port_range_rule(address, from_port, to_port, cidr) := {
	"address": address,
	"type": "aws_vpc_security_group_ingress_rule",
	"change": {
		"actions": ["create"],
		"after": {
			"from_port": from_port,
			"to_port": to_port,
			"cidr_ipv4": cidr,
			"description": "test rule",
		},
		"after_unknown": {},
	},
}

# --- SG-001 ----------------------------------------------------------------

test_ssh_open_to_world_is_denied if {
	result := network.deny with input as {
		"resource_changes": [ingress_rule("aws_vpc_security_group_ingress_rule.ssh", 22, "0.0.0.0/0")],
		"exceptions": [],
	}
	count(result) == 1
}

test_rdp_open_to_world_is_denied if {
	# The specific finding from this portfolio's own audit.
	result := network.deny with input as {
		"resource_changes": [ingress_rule("aws_vpc_security_group_ingress_rule.rdp", 3389, "0.0.0.0/0")],
		"exceptions": [],
	}
	count(result) == 1
}

test_postgres_open_to_world_is_denied if {
	result := network.deny with input as {
		"resource_changes": [ingress_rule("r.db", 5432, "0.0.0.0/0")],
		"exceptions": [],
	}
	count(result) == 1
}

test_ipv6_world_is_also_denied if {
	# ::/0 is the same exposure as 0.0.0.0/0 and is easy to forget.
	result := network.deny with input as {
		"resource_changes": [ingress_rule("r.ssh6", 22, "::/0")],
		"exceptions": [],
	}
	count(result) == 1
}

test_https_open_to_world_is_allowed if {
	# 443 from anywhere is the entire point of a public load balancer.
	result := network.deny with input as {
		"resource_changes": [ingress_rule("r.https", 443, "0.0.0.0/0")],
		"exceptions": [],
	}
	count(result) == 0
}

test_ssh_from_a_known_cidr_is_allowed if {
	result := network.deny with input as {
		"resource_changes": [ingress_rule("r.ssh", 22, "10.0.0.0/8")],
		"exceptions": [],
	}
	count(result) == 0
}

test_wide_port_range_covering_ssh_is_denied if {
	# from_port 0 to_port 65535 is the classic "allow everything" that a single-port
	# equality check would miss.
	result := network.deny with input as {
		"resource_changes": [port_range_rule("r.all", 0, 65535, "0.0.0.0/0")],
		"exceptions": [],
	}
	count(result) > 0
}

test_deletion_is_not_evaluated if {
	# A resource on its way out should not need to satisfy a policy about how it should
	# be configured, or a non-compliant resource could never be deleted.
	rule := ingress_rule("r.ssh", 22, "0.0.0.0/0")
	deleting := json.patch(rule, [{"op": "replace", "path": "/change/actions", "value": ["delete"]}])

	result := network.deny with input as {
		"resource_changes": [deleting],
		"exceptions": [],
	}
	count(result) == 0
}

test_exception_suppresses_the_finding if {
	result := network.deny with input as {
		"resource_changes": [ingress_rule("module.legacy.aws_vpc_security_group_ingress_rule.ssh", 22, "0.0.0.0/0")],
		"exceptions": [{
			"rule": "SG-001",
			"resource": "module.legacy.*",
		}],
	}
	count(result) == 0
}

test_exception_for_a_different_rule_does_not_suppress if {
	# An exception must be scoped to the rule it was granted for.
	result := network.deny with input as {
		"resource_changes": [ingress_rule("module.legacy.aws_vpc_security_group_ingress_rule.ssh", 22, "0.0.0.0/0")],
		"exceptions": [{
			"rule": "RDS-001",
			"resource": "module.legacy.*",
		}],
	}
	count(result) == 1
}

test_exception_for_a_different_resource_does_not_suppress if {
	result := network.deny with input as {
		"resource_changes": [ingress_rule("module.app.aws_vpc_security_group_ingress_rule.ssh", 22, "0.0.0.0/0")],
		"exceptions": [{
			"rule": "SG-001",
			"resource": "module.legacy.*",
		}],
	}
	count(result) == 1
}

# --- SG-003 ----------------------------------------------------------------

test_rule_without_description_is_denied if {
	rule := ingress_rule("r.x", 443, "0.0.0.0/0")
	no_desc := json.remove(rule, ["/change/after/description"])

	result := network.deny with input as {
		"resource_changes": [no_desc],
		"exceptions": [],
	}
	count(result) == 1
}

# --- LB-001 / LB-002 -------------------------------------------------------

test_http_listener_that_forwards_is_denied if {
	result := network.deny with input as {
		"resource_changes": [{
			"address": "aws_lb_listener.http",
			"type": "aws_lb_listener",
			"change": {
				"actions": ["create"],
				"after": {
					"protocol": "HTTP",
					"default_action": [{"type": "forward"}],
				},
				"after_unknown": {},
			},
		}],
		"exceptions": [],
	}
	count(result) == 1
}

test_http_listener_that_redirects_is_allowed if {
	# Port 80 existing purely to redirect to 443 is the correct pattern.
	result := network.deny with input as {
		"resource_changes": [{
			"address": "aws_lb_listener.redirect",
			"type": "aws_lb_listener",
			"change": {
				"actions": ["create"],
				"after": {
					"protocol": "HTTP",
					"default_action": [{"type": "redirect"}],
				},
				"after_unknown": {},
			},
		}],
		"exceptions": [],
	}
	count(result) == 0
}

test_deprecated_tls_policy_is_denied if {
	result := network.deny with input as {
		"resource_changes": [{
			"address": "aws_lb_listener.https",
			"type": "aws_lb_listener",
			"change": {
				"actions": ["create"],
				"after": {
					"protocol": "HTTPS",
					"ssl_policy": "ELBSecurityPolicy-TLS-1-0-2015-04",
					"default_action": [{"type": "forward"}],
				},
				"after_unknown": {},
			},
		}],
		"exceptions": [],
	}
	count(result) == 1
}

test_modern_tls_policy_is_allowed if {
	result := network.deny with input as {
		"resource_changes": [{
			"address": "aws_lb_listener.https",
			"type": "aws_lb_listener",
			"change": {
				"actions": ["create"],
				"after": {
					"protocol": "HTTPS",
					"ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
					"default_action": [{"type": "forward"}],
				},
				"after_unknown": {},
			},
		}],
		"exceptions": [],
	}
	count(result) == 0
}
