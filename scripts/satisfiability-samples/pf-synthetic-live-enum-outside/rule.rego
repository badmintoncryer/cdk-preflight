package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: "SUPER_GLACIER" is outside the StorageClass enum
# of the AWS::S3::Bucket provider schema, but that does NOT make this rule
# dead: a template can carry the literal "SUPER_GLACIER" and the rule fires
# on it at synth time (the schema enum constrains deploys, not template
# contents). This sample was previously classified as a dead sample on the
# opposite assumption; the real rule pf-s3-website-protocol-enum — which
# fires exactly on Protocol values outside {"http", "https"} and has
# real-deploy evidence — proved that assumption wrong, so the scanner no
# longer asserts schema enums as constraints.
# Expected verdict: SAT (must NOT be flagged dead).
violation contains make_diag_full("pf-synthetic-live-enum-outside", "ERROR", name,
	"Properties.LifecycleConfiguration.Rules",
	"synthetic live sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::Bucket")
	some rule in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	some t in object.get(rule.value, "Transitions", [])
	sc := _pf_oval(t, "StorageClass")
	sc == "SUPER_GLACIER"
}
