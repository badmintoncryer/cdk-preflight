package cdk_preflight

import rego.v1

# キャッシュ動作の MinTTL は 0 以上。CreateDistribution は -1 を「The parameter MinTTL is not within allowed range.」で
# 断り、0 は受ける（2026-12-10 実測）。
_pf_cf_min_ttl_negative_fix := "Set MinTTL to 0 or more seconds (0 lets the origin's Cache-Control decide), or move the behavior to a cache policy (CachePolicyId), whose TTLs replace MinTTL"

_pf_cf_min_ttl_negative_url := "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/Expiration.html"

violation contains make_diag_full("pf-cloudfront-min-ttl-negative", "ERROR", name, sprintf("%s.MinTTL", [b.path]),
	sprintf("MinTTL %v is negative", [mn]),
	_pf_cf_min_ttl_negative_fix, _pf_cf_min_ttl_negative_url) if {
	some name in resources_of_type("AWS::CloudFront::Distribution")
	some b in _pf_cflib_behaviors(name)
	is_object(b.value)
	mn := _pf_onum(b.value, "MinTTL")
	mn < 0
}
