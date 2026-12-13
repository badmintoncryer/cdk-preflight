package cdk_preflight

import rego.v1

# MSK Serverless attaches to at most 5 VPCs. CreateClusterV2 rejects a sixth with "The size of list
# should be between 1 and 5. ... InvalidParameter: vpcConfigs". The lower end is not in the CloudFormation schema (no minItems):
# an empty list gets the same message (api and bench 2026-12-13).
violation contains make_diag_full("pf-msk-serverless-vpc-configs-max", "ERROR", name,
	"Properties.VpcConfigs",
	sprintf("VpcConfigs lists %d VPC configurations; the create fails with \"The size of list should be between 1 and 5\"", [n]),
	"Attach the serverless cluster to at most 5 VPCs",
	"https://docs.aws.amazon.com/msk/latest/developerguide/serverless.html") if {
	some name in resources_of_type("AWS::MSK::ServerlessCluster")
	_pf_static_list(name, "Properties.VpcConfigs")
	cfgs := flatten_list(name, "Properties.VpcConfigs")
	n := count(cfgs)
	n > 5
}

violation contains make_diag_full("pf-msk-serverless-vpc-configs-max", "ERROR", name,
	"Properties.VpcConfigs",
	"VpcConfigs is an empty list; the create fails with \"The size of list should be between 1 and 5\"",
	"Attach the serverless cluster to at least one VPC",
	"https://docs.aws.amazon.com/msk/latest/developerguide/serverless.html") if {
	some name in resources_of_type("AWS::MSK::ServerlessCluster")
	_pf_ll_raw(name, "Properties.VpcConfigs") == []
}
