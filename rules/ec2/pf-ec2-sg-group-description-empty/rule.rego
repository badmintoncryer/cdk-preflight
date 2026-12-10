package cdk_preflight

import rego.v1

_pf_ec2sgde_url := "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateSecurityGroup.html"

# GroupDescription は必須で、空文字列は書いていないのと同じに扱われる（MissingParameter）。
# 省略は同梱エンジンの必須チェックが止めるので、ここは "" だけを見る
violation contains make_diag_full("pf-ec2-sg-group-description-empty", "ERROR", name,
	"Properties.GroupDescription",
	"GroupDescription is an empty string; EC2 treats it as missing (\"The request must contain the parameter GroupDescription\")",
	"Write a non-empty GroupDescription (up to 255 ASCII characters). In CDK, set description on ec2.SecurityGroup, or leave it out to get the default",
	_pf_ec2sgde_url) if {
	some name in resources_of_type("AWS::EC2::SecurityGroup")
	_pf_lit(name, "Properties.GroupDescription") == ""
}
