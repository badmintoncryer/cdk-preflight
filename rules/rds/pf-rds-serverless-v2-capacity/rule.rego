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

violation contains make_diag_full("pf-rds-serverless-v2-capacity", "ERROR", name,
	"Properties.ServerlessV2ScalingConfiguration.MaxCapacity",
	sprintf("MaxCapacity %v is above %v ACUs (\"The valid scaling range for this cluster is 0.0 to %v.0.\")", [mx, cap, cap]),
	sprintf("Use at most %v ACUs", [cap]),
	_pf_rdssv2_url) if {
	some name in resources_of_type("AWS::RDS::DBCluster")
	mx := _pf_num(name, "Properties.ServerlessV2ScalingConfiguration.MaxCapacity")
	cap := _pf_rdssv2_cap(name)
	mx > cap
}

# Aurora MySQL raised the ceiling to 384 ACUs on 2026-11-23 (supported engine
# versions only, so 257-384 on an older MySQL version is left unflagged).
# 256 applies only when the engine is a known literal other than aurora-mysql;
# an engine behind Ref / Fn::If gets the looser 384 so it is never a false positive.
_pf_rdssv2_cap(name) := 256 if {
	eng := resolve(name, "Properties.Engine")
	is_string(eng)
	lower(eng) != "aurora-mysql"
} else := 384
