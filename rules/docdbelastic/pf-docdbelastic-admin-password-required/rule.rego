package cdk_preflight

import rego.v1

_pf_dbepwr_url := "https://docs.aws.amazon.com/documentdb/latest/developerguide/API_elastic_CreateCluster.html"

# AdminUserPassword is optional in the registry schema but required by CreateCluster, for both AuthType values.
violation contains make_diag_full("pf-docdbelastic-admin-password-required", "ERROR", name,
	"Properties.AdminUserPassword",
	"the cluster has no AdminUserPassword; the CloudFormation handler fails with \"Invalid request provided: required key [AdminUserPassword] not found\" (CreateCluster itself requires it too)",
	"Add AdminUserPassword: with AuthType PLAIN_TEXT the password itself (8-99 characters, e.g. a {{resolve:secretsmanager:...}} dynamic reference), with SECRET_ARN the ARN of a Secrets Manager secret",
	_pf_dbepwr_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "AdminUserPassword", "__pf_absent") == "__pf_absent"
}
