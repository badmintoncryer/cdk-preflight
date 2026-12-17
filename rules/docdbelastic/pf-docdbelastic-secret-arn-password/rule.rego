package cdk_preflight

import rego.v1

_pf_dbesa_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-docdbelastic-cluster.html#cfn-docdbelastic-cluster-authtype"

violation contains make_diag_full("pf-docdbelastic-secret-arn-password", "ERROR", name,
	"Properties.AdminUserPassword",
	"AuthType is SECRET_ARN but AdminUserPassword is not an ARN; CreateCluster fails with \"Invalid ARN specified for admin secret\"",
	"With AuthType SECRET_ARN, set AdminUserPassword to the ARN of a Secrets Manager secret (Ref of an AWS::SecretsManager::Secret, or secret.secretArn in CDK); to pass the password itself, use AuthType PLAIN_TEXT",
	_pf_dbesa_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	_pf_lit(name, "Properties.AuthType") == "SECRET_ARN"
	pw := _pf_lit(name, "Properties.AdminUserPassword")
	is_string(pw)
	not startswith(pw, "arn:")
}
