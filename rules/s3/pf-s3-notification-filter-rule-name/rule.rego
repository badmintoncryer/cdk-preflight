package cdk_preflight

import rego.v1

_pf_s3nfn_fix := "Name each filter rule 'prefix' or 'suffix' (S3 ignores case)"

_pf_s3nfn_url := "https://docs.aws.amazon.com/AmazonS3/latest/userguide/notification-how-to-filtering.html"

# S3 compares the name without case (measured 2026-12-09: 'Prefix' and
# 'SUFFIX' are accepted and stored as 'Prefix' / 'Suffix'), so only a literal
# that is neither word in any case fires. The registry schema has no enum here.
violation contains make_diag_full("pf-s3-notification-filter-rule-name", "ERROR", name,
	sprintf("Properties.NotificationConfiguration.%v.%d.Filter.S3Key.Rules.%d.Name", [c.k, c.i, i]),
	sprintf("filter rule name '%v' is neither 'prefix' nor 'suffix'", [n]),
	_pf_s3nfn_fix, _pf_s3nfn_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	some c in _pf_s3lib_notifs(name)
	f := object.get(c.v, "Filter", {})
	is_object(f)
	key := object.get(f, "S3Key", {})
	is_object(key)
	rules := object.get(key, "Rules", [])
	is_array(rules)
	some i, r in rules
	is_object(r)
	n := _pf_s3lib_lit(_pf_oval(r, "Name"))
	not lower(n) in {"prefix", "suffix"}
}
