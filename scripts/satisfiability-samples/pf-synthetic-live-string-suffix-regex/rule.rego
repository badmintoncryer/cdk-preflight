package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: the pf-s3express-ap-name-suffix shape. The access
# point name must NOT match the suffix pattern --[a-z0-9-]+--xa-s3$; a plain
# name satisfies that, so this must stay SAT. It pins the negated regex.match
# translation (search semantics with a trailing $ anchor).
violation contains make_diag_full("pf-synthetic-live-string-suffix-regex", "ERROR", name,
	"Properties.Name",
	"synthetic live sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3Express::AccessPoint")
	n := _pf_s3xlib_lit(name, "Properties.Name")
	not regex.match("--[a-z0-9-]+--xa-s3$", n)
}
