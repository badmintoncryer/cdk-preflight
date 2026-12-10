package cdk_preflight

import rego.v1

_pf_ec2sgl_url := "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateSecurityGroup.html"

# 文字の種類は同梱エンジンの E1153 が見ているが、長さ（255 文字まで）は見ていない
violation contains make_diag_full("pf-ec2-sg-group-name-length", "ERROR", name,
	"Properties.GroupName",
	sprintf("GroupName is %d characters; EC2 accepts at most 255 (\"Length exceeds maximum of 255\")", [count(n)]),
	"Shorten GroupName to 255 characters or fewer, or drop it and let CloudFormation generate a name (put the long text in a Name tag or GroupDescription, which is also capped at 255)",
	_pf_ec2sgl_url) if {
	some name in resources_of_type("AWS::EC2::SecurityGroup")
	n := _pf_lit(name, "Properties.GroupName")
	is_string(n)
	count(n) > 255
}
