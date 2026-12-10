package cdk_preflight

import rego.v1

# SYNTHETIC LIVE SAMPLE: the pf-s3-storagelens-include-empty count shape.
# count() of a helper-call expression is modelled as one numeric variable
# keyed by the expression text, so count(...) == 0 is a real (satisfiable)
# constraint instead of a dropped line reading UNKNOWN. An empty entry
# list satisfies it, so this must stay SAT.
violation contains make_diag_full("pf-synthetic-live-count-zero", "ERROR", name,
	"Properties.StorageLensConfiguration",
	"synthetic live sample",
	"n/a", "n/a") if {
	some name in resources_of_type("AWS::S3::StorageLens")
	sel := resolve(name, "Properties.StorageLensConfiguration.Include")
	count(_pf_s3sle_entries(sel)) == 0
}
