package cdk_preflight

import rego.v1

# RecordSets: [] は CloudFormation のハンドラーが "Property RecordSets cannot be empty." で止める
# （2026-12-09 実測。スキーマに minItems が無く、エンジンは黙る）。リストがリテラルのときだけ見る。

violation contains make_diag_full("pf-route53-recordsetgroup-empty", "ERROR", name,
	"Properties.RecordSets",
	"RecordSets is an empty list; CloudFormation rejects it (\"Property RecordSets cannot be empty.\")",
	"Put at least one record set in the group, or remove the AWS::Route53::RecordSetGroup",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53-recordsetgroup.html") if {
	some name in resources_of_type("AWS::Route53::RecordSetGroup")
	rs := _pf_r53lib_get(_pf_r53lib_props(name), "RecordSets")
	is_array(rs)
	count(rs) == 0
}
