package cdk_preflight

import rego.v1

_pf_rdssv2_url := "https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-serverless-v2.setting-capacity.html"

violation contains make_diag_full("pf-rds-serverless-v2-capacity", "ERROR", name,
	"Properties.ServerlessV2ScalingConfiguration.MinCapacity",
	sprintf("MinCapacity %v exceeds MaxCapacity %v (\"minimum capacity must be less than or equal to maximum capacity\")", [mn, mx]),
	"Keep MinCapacity <= MaxCapacity",
	_pf_rdssv2_url) if {
	some name in resources_of_type("AWS::RDS::DBCluster")
	mn := _pf_num(name, "Properties.ServerlessV2ScalingConfiguration.MinCapacity")
	mx := _pf_num(name, "Properties.ServerlessV2ScalingConfiguration.MaxCapacity")
	mn > mx
}

# 384 ACUs is the ceiling of both Serverless v2 engines: Aurora MySQL since
# 2026-11-23 and Aurora PostgreSQL since 2026-10-27 (#461; the PostgreSQL raise
# was missed when #450 lifted MySQL alone, so PostgreSQL clusters at 257-384
# fired). Only supported engine versions take more than 256, and the version is
# left to the engine, as for MySQL.
violation contains make_diag_full("pf-rds-serverless-v2-capacity", "ERROR", name,
	"Properties.ServerlessV2ScalingConfiguration.MaxCapacity",
	sprintf("MaxCapacity %v is above 384 ACUs (\"The valid scaling range for this cluster is 0.0 to 384.0.\")", [mx]),
	"Use at most 384 ACUs",
	_pf_rdssv2_url) if {
	some name in resources_of_type("AWS::RDS::DBCluster")
	mx := _pf_num(name, "Properties.ServerlessV2ScalingConfiguration.MaxCapacity")
	mx > 384
}
