package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: "SUPER_GLACIER" is not in the StorageClass enum of
# the AWS::S3::Bucket provider schema, so this can never fire.
violation contains make_diag_full("pf-synthetic-dead-enum-violation", "ERROR", name,
	"Properties.LifecycleConfiguration.Rules",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	some rule in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	some t in object.get(rule.value, "Transitions", [])
	sc := _pf_oval(t, "StorageClass")
	sc == "SUPER_GLACIER"
}
