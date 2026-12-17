package cdk_preflight

import rego.v1

# スキーマは Rule.Name に長さの上限を持たない。SES は 64 文字までを受け付ける（api 2026-12-17 us-east-1: 64 文字は通り、
# 65 文字は "Not a valid ruleName"）。文字の種類と先頭・末尾は pf-ses-receipt-rule-name-charset が見る。
violation contains make_diag_full("pf-ses-receipt-rule-name-length", "ERROR", name,
	"Properties.Rule.Name",
	sprintf("Rule.Name is %d characters; the stack fails with \"Not a valid ruleName: %v\"", [count(n), n]),
	"Shorten the rule name to 64 characters or fewer, or leave Rule.Name out and let CloudFormation generate one",
	"https://docs.aws.amazon.com/ses/latest/APIReference/API_ReceiptRule.html") if {
	some name in resources_of_type("AWS::SES::ReceiptRule")
	n := _pf_lit(name, "Properties.Rule.Name")
	is_string(n)
	count(n) > 64
}
