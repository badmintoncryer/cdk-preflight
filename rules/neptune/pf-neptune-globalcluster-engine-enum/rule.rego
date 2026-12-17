package cdk_preflight

import rego.v1

# The registry schema's enum is [neptune], but the bundled engine reports a mismatch only as W3030/WARN (1.17.1),
# so nothing blocks the deploy. CloudFormation's raw-schema validation stops the stack with a message that names no
# property; CreateGlobalCluster itself answers "Invalid DB engine" (case variants included, 2026-12-17).
violation contains make_diag_full("pf-neptune-globalcluster-engine-enum", "ERROR", name,
	"Properties.Engine",
	sprintf("Engine '%s' is not 'neptune' (the value is case-sensitive); the deploy fails with \"%s is not a valid enum value. Supported values: [neptune]\"", [v, v]),
	"Write Engine: neptune in lower case, or omit Engine and let SourceDBClusterIdentifier decide it",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-neptune-globalcluster.html") if {
	some name in resources_of_type("AWS::Neptune::GlobalCluster")
	v := _pf_lit(name, "Properties.Engine")
	is_string(v)
	v != "neptune"
}
