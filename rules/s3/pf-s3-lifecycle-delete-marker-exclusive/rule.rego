package cdk_preflight

import rego.v1

_pf_s3ldx_fix := "Put ExpiredObjectDeleteMarker in its own untagged rule"

_pf_s3ldx_url := "https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html"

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
	object.get(rule.value, k, "__pf_absent") != "__pf_absent"
}

# Candidate (issue #503, emulator sweep): the S3 API reference says ExpiredObjectDeleteMarker
# "cannot be specified with Days or Date" without restricting that to true, and the emulator
# rejects ExpiredObjectDeleteMarker=false next to Days/Date with MalformedXML. Not yet measured on
# real AWS: CloudFormation may drop a false value before calling S3. TagFilters is left out here
# because no deploy or sweep has measured false + TagFilters.
violation contains make_diag_full("pf-s3-lifecycle-delete-marker-exclusive", "ERROR", name,
	sprintf("Properties.LifecycleConfiguration.Rules.%d.ExpiredObjectDeleteMarker", [rule.index]),
	sprintf("ExpiredObjectDeleteMarker (false) is set together with %v; S3 rejects the element next to an expiration whatever its value", [k]),
	"Remove ExpiredObjectDeleteMarker: false from a rule that sets an expiration", _pf_s3ldx_url) if {
	some name in resources_of_type("AWS::S3::Bucket")
	_pf_static_list(name, "Properties.LifecycleConfiguration.Rules")
	some rule in flatten_list(name, "Properties.LifecycleConfiguration.Rules")
	is_object(rule.value)
	_pf_oval(rule.value, "ExpiredObjectDeleteMarker") == false
	some k in ["ExpirationInDays", "ExpirationDate"]
	object.get(rule.value, k, "__pf_absent") != "__pf_absent"
}
