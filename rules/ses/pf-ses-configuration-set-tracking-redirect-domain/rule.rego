package cdk_preflight

import rego.v1

# スキーマは TrackingOptions.CustomRedirectDomain を任意にしている。SES v2 は TrackingOptions を送るなら
# CustomRedirectDomain を要求する（api 2026-12-17 us-east-1: TrackingOptions {} は "CustomRedirectDomain must be specified."）。
violation contains make_diag_full("pf-ses-configuration-set-tracking-redirect-domain", "ERROR", name,
	"Properties.TrackingOptions",
	"TrackingOptions has no CustomRedirectDomain; the stack fails with \"CustomRedirectDomain must be specified.\"",
	"Set CustomRedirectDomain to a domain verified in SES (with HttpsPolicy if you need HTTPS), or remove TrackingOptions to use the default SES tracking domain",
	"https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_TrackingOptions.html") if {
	some name in resources_of_type("AWS::SES::ConfigurationSet")
	props := input.resources[name].properties
	is_object(props)
	t := object.get(props, "TrackingOptions", null)
	is_object(t)
	not _pf_sesrx_marker(t)
	object.get(t, "CustomRedirectDomain", "__pf_absent") == "__pf_absent"
}
