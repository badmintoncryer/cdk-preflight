package cdk_preflight

import rego.v1

# SYNTHETIC DEAD SAMPLE: ExpirationInDays must be both present and absent.
violation contains make_diag_full("pf-synthetic-dead-presence-absence", "ERROR", name,
	"Properties.LifecycleConfiguration.Rules",
	"synthetic dead sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	some rule in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	object.get(rule.value, "ExpirationInDays", "__pf_absent") != "__pf_absent"
	object.get(rule.value, "ExpirationInDays", "__pf_absent") == "__pf_absent"
}
