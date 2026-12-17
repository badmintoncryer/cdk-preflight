package cdk_preflight

import rego.v1

# CreateCluster folds the case of ClusterType (Single-Node is accepted), so only values
# that are neither single-node nor multi-node in any case are judged.
violation contains make_diag_full("pf-redshift-cluster-type-enum", "ERROR", name,
	"Properties.ClusterType",
	sprintf("ClusterType '%s' is neither single-node nor multi-node; CreateCluster rejects it (\"Invalid cluster type. Cluster type can be one of multi-node or single-node\")", [t]),
	"Set ClusterType to single-node or multi-node (multi-node also needs NumberOfNodes of 2 or more)",
	"https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateCluster.html") if {
	some name in resources_of_type("AWS::Redshift::Cluster")
	t := _pf_lit(name, "Properties.ClusterType")
	is_string(t)
	not lower(t) in {"single-node", "multi-node"}
}
