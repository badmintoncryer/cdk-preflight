package cdk_preflight

import rego.v1

# CreateSession GlueVersion: "The GlueVersion must be greater than 2.0." The schema only checks
# the shape of the string.
violation contains make_diag_full("pf-glue-session-version", "ERROR", name,
	"Properties.GlueVersion",
	sprintf("GlueVersion %s is not above 2.0; Glue interactive sessions need 3.0 or later", [v]),
	"Set GlueVersion to 3.0 or later",
	"https://docs.aws.amazon.com/glue/latest/webapi/API_CreateSession.html") if {
	some name in resources_of_type("AWS::Glue::Session")
	v := _pf_lit(name, "Properties.GlueVersion")
	is_string(v)
	regex.match(`^[0-9]+(\.[0-9]+)?$`, v)
	_pf_tonum(v) <= 2
}
