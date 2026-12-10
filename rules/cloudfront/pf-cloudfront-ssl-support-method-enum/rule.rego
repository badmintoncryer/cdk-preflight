package cdk_preflight

import rego.v1

# ViewerCertificate.SslSupportMethod は sni-only / vip / static-ip のどれか（大文字小文字も区別）。CreateDistribution は
# SNI-ONLY を「Member must satisfy enum value set」で断る（2026-12-10 実測）。
_pf_cf_ssl_support_method_enum_fix := "Use sni-only (lower case); vip costs extra and static-ip is only for accounts AWS has enabled it for"

_pf_cf_ssl_support_method_enum_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-cloudfront-distribution-viewercertificate.html"

violation contains make_diag_full("pf-cloudfront-ssl-support-method-enum", "ERROR", name, "Properties.DistributionConfig.ViewerCertificate.SslSupportMethod",
	sprintf("SslSupportMethod %v is not a valid value", [m]),
	_pf_cf_ssl_support_method_enum_fix, _pf_cf_ssl_support_method_enum_url) if {
	some name in resources_of_type("AWS::CloudFront::Distribution")
	cfg := _pf_cflib_config(name)
	vc := object.get(cfg, "ViewerCertificate", null)
	is_object(vc)
	m := object.get(vc, "SslSupportMethod", null)
	is_string(m)
	not m in {"sni-only", "vip", "static-ip"}
}
