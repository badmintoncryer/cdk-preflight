package cdk_preflight

import rego.v1

# SYNTHETIC LIVE CONTROL: both literals are real values, no contradiction.
# Expected verdict: SAT (must NOT be flagged dead).
violation contains make_diag_full("pf-synthetic-live-control", "ERROR", name,
	"Properties.AccessControl",
	"synthetic live control",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	resolve(name, "Properties.AccessControl") == "Private"
	some rule in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	some t in object.get(rule.value, "Transitions", [])
	sc := _pf_oval(t, "StorageClass")
	sc == "GLACIER"
}
