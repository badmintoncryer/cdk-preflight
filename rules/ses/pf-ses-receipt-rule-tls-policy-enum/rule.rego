package cdk_preflight

import rego.v1

# スキーマは Rule.TlsPolicy を素の文字列で通す。SES v1 の列挙は大文字小文字を区別する [Optional, Require] で、
# 構成セット（AWS::SES::ConfigurationSet.DeliveryOptions.TlsPolicy、SES v2）の REQUIRE / OPTIONAL とは綴りが違う
# （api 2026-12-17 us-east-1: REQUIRE、require、空文字は拒否、Require / Optional は通る）。
violation contains make_diag_full("pf-ses-receipt-rule-tls-policy-enum", "ERROR", name,
	"Properties.Rule.TlsPolicy",
	sprintf("Rule.TlsPolicy '%v' is not a receipt rule TLS policy; the stack fails with \"Value at 'rule.tlsPolicy' failed to satisfy constraint: Member must satisfy enum value set: [Optional, Require]\"", [t]),
	"Use Require or Optional, spelled in mixed case; REQUIRE / OPTIONAL are the configuration set's (SES v2) spellings and do not work on a receipt rule",
	"https://docs.aws.amazon.com/ses/latest/APIReference/API_ReceiptRule.html") if {
	some name in resources_of_type("AWS::SES::ReceiptRule")
	t := _pf_lit(name, "Properties.Rule.TlsPolicy")
	is_string(t)
	not t in {"Require", "Optional"}
}
