package cdk_preflight

import rego.v1

# A Multi-AZ deployment needs a multi-node cluster. Judged only when MultiAZ is
# literally true and ClusterType is literally single-node (multi-node with one node
# is pf-redshift-multi-node-min-nodes).
violation contains make_diag_full("pf-redshift-multi-az-single-node", "ERROR", name,
	"Properties.MultiAZ",
	"MultiAZ is true on a single-node cluster; a Multi-AZ deployment needs a multi-node cluster",
	"Use ClusterType multi-node with NumberOfNodes 2 or more, or turn MultiAZ off",
	"https://docs.aws.amazon.com/redshift/latest/mgmt/test-cluster-multi-az.html") if {
	some name in resources_of_type("AWS::Redshift::Cluster")
	_pf_redshiftlib_true(name, "MultiAZ")
	_pf_redshiftlib_cluster_type(name) == "single-node"
}
