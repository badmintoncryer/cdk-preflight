package cdk_preflight

import rego.v1

# 大文字小文字を区別しない: Default / DEFAULT も同じ文面で断られる（2026-12-10 実測）
_pf_ec2sgn_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-securitygroup.html"

violation contains make_diag_full("pf-ec2-sg-group-name-default", "ERROR", name,
	"Properties.GroupName",
	sprintf("GroupName '%s' is reserved for the VPC default security group, in any letter case (\"Cannot use reserved security group name: %s\")", [n, n]),
	"Pick another name, or drop GroupName and let CloudFormation generate one",
	_pf_ec2sgn_url) if {
	some name in resources_of_type("AWS::EC2::SecurityGroup")
	n := _pf_lit(name, "Properties.GroupName")
	is_string(n)
	lower(n) == "default"
}
