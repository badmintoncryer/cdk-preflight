package cdk_preflight

import rego.v1

# S3 assumes the replication role for each object it copies, and
# PutBucketReplication does not check that it can. A role whose trust policy does
# not name s3.amazonaws.com deploys and then every object fails to replicate
# (failure reason AssumeRoleNotPermitted).
violation contains make_diag_full("pf-s3-replication-role-trust", "ERROR", name,
	"Properties.ReplicationConfiguration.Role",
	sprintf("ReplicationConfiguration.Role is role '%s', whose trust policy does not let s3.amazonaws.com assume it; every object fails to replicate", [role]),
	sprintf("Add s3.amazonaws.com to the Service principals of %s's AssumeRolePolicyDocument", [role]),
	"https://docs.aws.amazon.com/AmazonS3/latest/userguide/setting-repl-config-perm-overview.html") if {
	some name in resources_of_type("AWS::S3::Bucket")
	props := input.resources[name].properties
	is_object(props)
	rc := object.get(props, "ReplicationConfiguration", null)
	is_object(rc)
	role := _pf_iamlib_role_without_service(object.get(rc, "Role", null), "s3.amazonaws.com")
}
