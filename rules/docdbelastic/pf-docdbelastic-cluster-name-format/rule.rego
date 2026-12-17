package cdk_preflight

import rego.v1

_pf_dbecn_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-docdbelastic-cluster.html#cfn-docdbelastic-cluster-clustername"

_pf_dbecn_fix := "Start ClusterName with a letter and use letters, numbers and single hyphens between them (no leading, trailing or doubled hyphens, no underscores), e.g. my-cluster-1"

# The registry schema carries this pattern without anchors, so the engine accepts any name that merely contains a match.
# Names over 50 characters are left to the engine's maxLength check.
violation contains make_diag_full("pf-docdbelastic-cluster-name-format", "ERROR", name,
	"Properties.ClusterName",
	sprintf("ClusterName '%s' is not letters and numbers joined by single hyphens, starting with a letter; CreateCluster fails with \"Invalid cluster name - %s.\"", [n, n]),
	_pf_dbecn_fix, _pf_dbecn_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	n := _pf_lit(name, "Properties.ClusterName")
	is_string(n)
	count(n) <= 50
	not regex.match(`^[A-Za-z][A-Za-z0-9]*(-[A-Za-z0-9]+)*$`, n)
}
