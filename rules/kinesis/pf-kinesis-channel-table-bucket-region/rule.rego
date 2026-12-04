package cdk_preflight

import rego.v1

# The schema pattern of S3TablesConfiguration.TableBucketARN accepts any Region;
# CreateChannel answers "The region specified in ...TableBucketARN does not match
# the endpoint region". Judged only when the ARN resolves to a string whose Region
# field is a literal Region name; data.cdk_preflight.deploy_region is injected only
# in enforce mode, so the rule stays silent otherwise. An Fn::If item or value is
# skipped: resolve() would pick one branch.

_pf_kctb_region(s) := r if {
	is_string(s)
	parts := split(s, ":")
	count(parts) >= 6
	parts[0] == "arn"
	r := parts[3]
	regex.match(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`, r)
}

violation contains make_diag_full("pf-kinesis-channel-table-bucket-region", "ERROR", name,
	sprintf("Properties.S3TablesDestinationConfiguration.S3TablesConfigurationList.%d.TableBucketARN", [i]),
	sprintf("TableBucketARN names Region %v but the channel deploys to %v; CreateChannel rejects a table bucket in another Region", [r, reg]),
	"Use a table bucket in the Region the channel deploys into",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-kinesis-channel-s3tablesconfiguration.html") if {
	some name in resources_of_type("AWS::Kinesis::Channel")
	reg := data.cdk_preflight.deploy_region
	is_string(reg)
	l := input.resources[name].properties.S3TablesDestinationConfiguration.S3TablesConfigurationList
	is_array(l)
	some i, it in l
	not _pf_ll_conditional(it)
	not _pf_ll_conditional(object.get(it, "TableBucketARN", null))
	arn := resolve(name, sprintf("Properties.S3TablesDestinationConfiguration.S3TablesConfigurationList.%d.TableBucketARN", [i]))
	r := _pf_kctb_region(arn)
	r != reg
}
