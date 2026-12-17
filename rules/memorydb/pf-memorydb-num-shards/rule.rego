package cdk_preflight

import rego.v1

_pf_mdbns_url := "https://docs.aws.amazon.com/memorydb/latest/APIReference/API_CreateCluster.html"

_pf_mdbns_fix := "Set NumShards to 1 or more, or leave it unset for one shard"

violation contains make_diag_full("pf-memorydb-num-shards", "ERROR", name,
	"Properties.NumShards",
	sprintf("NumShards is %v; CreateCluster fails with \"Number of shards cannot be less than 1.\"", [v]),
	_pf_mdbns_fix, _pf_mdbns_url) if {
	some name in resources_of_type("AWS::MemoryDB::Cluster")
	v := _pf_num(name, "Properties.NumShards")
	v < 1
}
