package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-docdb-serverless-capacity-range", "ERROR", name,
	sprintf("Properties.ServerlessV2ScalingConfiguration.%s", [k]),
	sprintf("%s %v is outside 0 to 256 (\"Serverless v2 capacity value %v is not valid. The valid scaling range for this cluster is 0.0 to 256.0\")", [k, v, v]),
	"Use a capacity between 0.5 and 256 DCUs",
	"https://docs.aws.amazon.com/documentdb/latest/developerguide/API_ServerlessV2ScalingConfiguration.html") if {
	some name in _pf_docdb_clusters
	some k in ["MinCapacity", "MaxCapacity"]
	v := _pf_num(name, sprintf("Properties.ServerlessV2ScalingConfiguration.%s", [k]))
	_pf_docdb_capacity_out(v)
}

_pf_docdb_capacity_out(v) if v < 0

_pf_docdb_capacity_out(v) if v > 256
