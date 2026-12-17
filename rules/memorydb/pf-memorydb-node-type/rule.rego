package cdk_preflight

import rego.v1

_pf_mdbnt_url := "https://docs.aws.amazon.com/memorydb/latest/devguide/nodes.supportedtypes.html"

_pf_mdbnt_fix := "Use a MemoryDB node type, which always starts with db. (db.t4g.small, db.r7g.large); ElastiCache's cache.* types and bare EC2 instance types are not MemoryDB node types"

violation contains make_diag_full("pf-memorydb-node-type", "ERROR", name,
	"Properties.NodeType",
	sprintf("NodeType is '%s'; MemoryDB node types start with 'db.' and CreateCluster fails with \"Invalid node type specified.\"", [v]),
	_pf_mdbnt_fix, _pf_mdbnt_url) if {
	some name in resources_of_type("AWS::MemoryDB::Cluster")
	v := _pf_lit(name, "Properties.NodeType")
	is_string(v)
	not startswith(v, "db.")
}
