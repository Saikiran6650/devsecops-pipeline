# Encryption, backup and data-durability policies.
#
# The common thread: every one of these is either impossible or expensive to fix after the
# fact. An unencrypted RDS instance cannot be encrypted in place — it needs a snapshot,
# restore and cutover. A bucket without versioning cannot recover an object overwritten
# last week. Catching these at plan time is the only cheap moment.

package terraform.data_protection

import data.lib.plan
import rego.v1

# --- RDS -------------------------------------------------------------------

deny contains msg if {
	some r in plan.resources("aws_db_instance")
	not plan.has_exception(r, "RDS-001")
	not plan.known_equals(r, "storage_encrypted", true)
	not plan.is_unknown(r, "storage_encrypted")

	msg := sprintf(
		"RDS-001 %s is not encrypted at rest. This cannot be changed in place later — it requires a snapshot, restore and cutover.",
		[plan.address(r)],
	)
}

deny contains msg if {
	some r in plan.resources("aws_db_instance")
	not plan.has_exception(r, "RDS-002")
	plan.after(r).publicly_accessible == true

	msg := sprintf(
		"RDS-002 %s is publicly accessible. A database belongs in a private subnet with no route to an internet gateway.",
		[plan.address(r)],
	)
}

deny contains msg if {
	some r in plan.resources("aws_db_instance")
	not plan.has_exception(r, "RDS-003")
	plan.after(r).backup_retention_period == 0

	msg := sprintf(
		"RDS-003 %s has automated backups disabled, which also disables point-in-time recovery.",
		[plan.address(r)],
	)
}

# Production-specific rules keyed off the resource tags, so the same policy set serves
# both environments without needing separate policy bundles.
is_production(r) if {
	plan.after(r).tags.Environment == "prod"
}

deny contains msg if {
	some r in plan.resources("aws_db_instance")
	is_production(r)
	not plan.has_exception(r, "RDS-004")
	plan.after(r).skip_final_snapshot == true

	msg := sprintf(
		"RDS-004 %s is production and skips the final snapshot. That setting turns an accidental destroy into permanent data loss.",
		[plan.address(r)],
	)
}

deny contains msg if {
	some r in plan.resources("aws_db_instance")
	is_production(r)
	not plan.has_exception(r, "RDS-005")
	plan.after(r).multi_az == false

	msg := sprintf(
		"RDS-005 %s is production and single-AZ. An availability zone failure becomes a full outage with a restore-from-backup recovery time.",
		[plan.address(r)],
	)
}

deny contains msg if {
	some r in plan.resources("aws_db_instance")
	is_production(r)
	not plan.has_exception(r, "RDS-006")
	plan.after(r).deletion_protection == false

	msg := sprintf(
		"RDS-006 %s is production without deletion protection.",
		[plan.address(r)],
	)
}

# A password supplied by Terraform is written to state in plaintext. `manage_master_user_password`
# has RDS generate it into Secrets Manager instead, so it never enters Terraform's blast radius.
deny contains msg if {
	some r in plan.resources("aws_db_instance")
	not plan.has_exception(r, "RDS-007")
	after := plan.after(r)
	after.manage_master_user_password != true
	after.password

	msg := sprintf(
		"RDS-007 %s sets a master password through Terraform, which stores it in state in plaintext. Use manage_master_user_password.",
		[plan.address(r)],
	)
}

# --- S3 --------------------------------------------------------------------

deny contains msg if {
	some r in plan.resources("aws_s3_bucket_public_access_block")
	not plan.has_exception(r, "S3-001")
	after := plan.after(r)

	some field in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
	after[field] == false

	msg := sprintf(
		"S3-001 %s leaves %s disabled. All four public access block settings should be true.",
		[plan.address(r), field],
	)
}

# Buckets are checked for the *presence* of a companion resource rather than an attribute,
# because in provider v5 encryption, versioning and public access blocking are separate
# resources. A bucket with none of them is the AWS default: private but unversioned and
# one careless policy away from public.
deny contains msg if {
	some r in plan.resources("aws_s3_bucket")
	not plan.has_exception(r, "S3-002")
	bucket_address := plan.address(r)

	not has_companion("aws_s3_bucket_public_access_block", bucket_address)

	msg := sprintf(
		"S3-002 %s has no aws_s3_bucket_public_access_block. Create one alongside every bucket.",
		[bucket_address],
	)
}

deny contains msg if {
	some r in plan.resources("aws_s3_bucket")
	not plan.has_exception(r, "S3-003")
	bucket_address := plan.address(r)

	not has_companion("aws_s3_bucket_server_side_encryption_configuration", bucket_address)

	msg := sprintf(
		"S3-003 %s has no server-side encryption configuration.",
		[bucket_address],
	)
}

warn contains msg if {
	some r in plan.resources("aws_s3_bucket")
	bucket_address := plan.address(r)

	not has_companion("aws_s3_bucket_versioning", bucket_address)

	msg := sprintf(
		"S3-004 %s has no versioning configuration. Versioning is the practical defence against an accidental overwrite or delete.",
		[bucket_address],
	)
}

# A companion resource is matched by module path rather than by exact name, because the
# bucket and its settings are conventionally declared in the same module but with different
# resource names.
has_companion(kind, bucket_address) if {
	prefix := module_prefix(bucket_address)
	some c in plan.resources(kind)
	module_prefix(plan.address(c)) == prefix
}

module_prefix(addr) := prefix if {
	parts := split(addr, ".")
	prefix := concat(".", array.slice(parts, 0, count(parts) - 2))
}

module_prefix(addr) := "" if {
	parts := split(addr, ".")
	count(parts) <= 2
}

# --- EBS -------------------------------------------------------------------

deny contains msg if {
	some r in plan.resources("aws_ebs_volume")
	not plan.has_exception(r, "EBS-001")
	plan.after(r).encrypted == false

	msg := sprintf("EBS-001 %s is not encrypted.", [plan.address(r)])
}

deny contains msg if {
	some r in plan.resources("aws_launch_template")
	not plan.has_exception(r, "EBS-002")

	some mapping in plan.after(r).block_device_mappings
	some ebs in mapping.ebs
	ebs.encrypted == false

	msg := sprintf(
		"EBS-002 %s declares an unencrypted block device.",
		[plan.address(r)],
	)
}
