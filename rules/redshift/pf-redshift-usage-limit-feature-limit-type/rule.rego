package cdk_preflight

import rego.v1

# CreateUsageLimit LimitType: "If FeatureType is spectrum, then LimitType must be data-scanned. If
# FeatureType is concurrency-scaling, then LimitType must be time. If FeatureType is
# cross-region-datasharing, then LimitType must be data-scanned." The schema has both enums but
# no pairing.
_pf_rsulf_pair := {"spectrum": "data-scanned", "concurrency-scaling": "time", "cross-region-datasharing": "data-scanned"}

violation contains make_diag_full("pf-redshift-usage-limit-feature-limit-type", "ERROR", name,
	"Properties.LimitType",
	sprintf("FeatureType %s takes LimitType %s, not %s; CreateUsageLimit rejects the pair", [ft, want, lt]),
	sprintf("Set LimitType to %s for FeatureType %s", [want, ft]),
	"https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateUsageLimit.html") if {
	some name in resources_of_type("AWS::Redshift::UsageLimit")
	ft := _pf_lit(name, "Properties.FeatureType")
	lt := _pf_lit(name, "Properties.LimitType")
	want := _pf_rsulf_pair[ft]
	lt != want
}
