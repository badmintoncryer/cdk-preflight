package cdk_preflight

import rego.v1

# With AccessControlTranslation, S3 checks Destination.Account against the
# destination bucket's real owner. A destination bucket defined in the same
# template is owned by the stack's account, so a literal Account naming any
# other account fails. Needs the deploy environment (a concrete account); an
# external destination ARN is skipped (its owner is not in the template).
# Without AccessControlTranslation S3 does not compare the two.
violation contains make_diag_full("pf-s3-replication-acl-translation-account-mismatch", "ERROR", name,
	sprintf("Properties.ReplicationConfiguration.Rules.%d.Destination.Account", [rule.index]),
	sprintf("Destination.Account is %s but the destination bucket '%s' is created by this stack in %s; with AccessControlTranslation S3 rejects it with \"The destination bucket owner is different from the one specified in Account\"", [acct, dest, account]),
	"Set Destination.Account to the account that owns the destination bucket (${AWS::AccountId} for a bucket in this stack)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-replicationdestination.html") if {
	account := data.cdk_preflight.deploy_account
	some name in resources_of_type("AWS::S3::Bucket")
	some rule in flatten_list(name, "Properties.ReplicationConfiguration.Rules")
	is_object(rule.value)
	d := _pf_oval(rule.value, "Destination")
	is_object(d)
	_ := _pf_oval(d, "AccessControlTranslation")
	acct := _pf_lit(name, sprintf("Properties.ReplicationConfiguration.Rules.%d.Destination.Account", [rule.index]))
	is_string(acct)
	regex.match(`^[0-9]{12}$`, acct)
	acct != account
	dest := resolve(name, sprintf("Properties.ReplicationConfiguration.Rules.%d.Destination.Bucket", [rule.index]))
	is_string(dest)
	dest in resources_of_type("AWS::S3::Bucket")
}
