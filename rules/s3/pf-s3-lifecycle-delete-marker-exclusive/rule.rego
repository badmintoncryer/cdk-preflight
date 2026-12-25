package cdk_preflight

import rego.v1

_pf_s3ldx_fix := "Put ExpiredObjectDeleteMarker in its own untagged rule"

_pf_s3ldx_url := "https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html"

# An empty TagFilters is the same as no tag filter: the bucket deploys (#572).
violation contains make_diag_full("pf-s3-lifecycle-delete-marker-exclusive", "ERROR", name,
	sprintf("Properties.LifecycleConfiguration.Rules.%d.ExpiredObjectDeleteMarker", [rule.index]),
	sprintf("ExpiredObjectDeleteMarker is set together with %v; S3 rejects that combination", [k]),
	_pf_s3ldx_fix, _pf_s3ldx_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_static_list(name, "Properties.LifecycleConfiguration.Rules")
	some rule in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	is_object(rule.value)
	_pf_oval(rule.value, "ExpiredObjectDeleteMarker") == true
	some k in ["ExpirationInDays", "ExpirationDate", "TagFilters"]
	not object.get(rule.value, k, []) == []
}
