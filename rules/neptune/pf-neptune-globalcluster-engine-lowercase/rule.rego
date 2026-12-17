package cdk_preflight

import rego.v1

# CreateGlobalCluster の Engine は小文字の neptune だけ（Neptune は "Invalid DB engine"、2026-12-17 に実測）。
# スキーマの enum は ["neptune"] だが、同梱エンジンは大文字小文字違いを止めない。
violation contains make_diag_full("pf-neptune-globalcluster-engine-lowercase", "ERROR", name,
	"Properties.Engine",
	sprintf("Engine '%s' is not 'neptune'; the engine name is case-sensitive (\"Invalid DB engine\")", [v]),
	"Write Engine: neptune in lower case, or omit Engine and let SourceDBClusterIdentifier decide it",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-neptune-globalcluster.html") if {
	some name in resources_of_type("AWS::Neptune::GlobalCluster")
	v := _pf_lit(name, "Properties.Engine")
	is_string(v)
	v != "neptune"
	lower(v) == "neptune"
}
