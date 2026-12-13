package cdk_preflight

import rego.v1

# ValidationSettings.Mode は OFF と STRICT だけ（レジストリスキーマの enum。CloudFormation がハンドラーの前に
# 弾くが、同梱エンジンはこの型の enum を見ない: emulator-sweep 2026-12-13 の検知漏れの疑い）。
violation contains make_diag_full("pf-avp-policy-store-validation-mode", "ERROR", name, "Properties.ValidationSettings.Mode",
	sprintf("ValidationSettings.Mode is %v; the policy store accepts only OFF and STRICT (upper case)", [v]),
	"Set ValidationSettings.Mode to STRICT (policies are checked against the schema) or OFF (no schema check). The value is case-sensitive, and DeletionProtection's ENABLED / DISABLED belong to DeletionProtection.Mode, not here",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-verifiedpermissions-policystore-validationsettings.html") if {
	some name in resources_of_type("AWS::VerifiedPermissions::PolicyStore")
	v := _pf_lit(name, "Properties.ValidationSettings.Mode")
	is_string(v)
	not v in {"OFF", "STRICT"}
}
