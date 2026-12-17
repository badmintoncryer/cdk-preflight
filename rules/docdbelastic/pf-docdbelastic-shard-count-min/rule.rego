package cdk_preflight

import rego.v1

_pf_dbemin_url := "https://docs.aws.amazon.com/documentdb/latest/developerguide/limits.html"

violation contains make_diag_full("pf-docdbelastic-shard-count-min", "ERROR", name,
	"Properties.ShardCount",
	sprintf("ShardCount is %v; CreateCluster fails with \"Invalid Input - '%v'. ShardCount should be between 1 and 32.\"", [v, v]),
	"Use at least 1 shard (1-32)", _pf_dbemin_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	v := _pf_num(name, "Properties.ShardCount")
	v < 1
}

violation contains make_diag_full("pf-docdbelastic-shard-count-min", "ERROR", name,
	"Properties.ShardInstanceCount",
	sprintf("ShardInstanceCount is %v; CreateCluster fails with \"Invalid Input - '%v'. ShardInstanceCount should be between 1 and 16.\"", [v, v]),
	"Use at least 1 instance per shard (1-16), or leave ShardInstanceCount out", _pf_dbemin_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	v := _pf_num(name, "Properties.ShardInstanceCount")
	v < 1
}
