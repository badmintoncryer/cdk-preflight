package cdk_preflight

import rego.v1

# GeoRestriction.RestrictionType は none / whitelist / blacklist のどれか。CreateDistribution は allowlist を
# 「Member must satisfy enum value set」で断る（2026-12-10 実測）。
_pf_cf_geo_restriction_type_enum_fix := "Use whitelist (serve only the listed countries), blacklist (block them) or none; CloudFront still uses the old names, so allowlist and blocklist are not accepted"

_pf_cf_geo_restriction_type_enum_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-cloudfront-distribution-georestriction.html"

violation contains make_diag_full("pf-cloudfront-geo-restriction-type-enum", "ERROR", name, "Properties.DistributionConfig.Restrictions.GeoRestriction.RestrictionType",
	sprintf("RestrictionType %v is not a valid value", [t]),
	_pf_cf_geo_restriction_type_enum_fix, _pf_cf_geo_restriction_type_enum_url) if {
	some name in resources_of_type("AWS::CloudFront::Distribution")
	cfg := _pf_cflib_config(name)
	r := object.get(cfg, "Restrictions", null)
	is_object(r)
	g := object.get(r, "GeoRestriction", null)
	is_object(g)
	t := object.get(g, "RestrictionType", null)
	is_string(t)
	not t in {"none", "whitelist", "blacklist"}
}
