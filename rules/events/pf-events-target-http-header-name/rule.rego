package cdk_preflight

import rego.v1

# HttpParameters.HeaderParameters keys are HTTP header names: the PutTargets
# request model requires 1 to 512 characters matching
# ^[!#$%&'*+-.^_`|~0-9a-zA-Z]+$ ("Map keys must satisfy constraint"). Measured
# 2026-12-09, events:PutTargets, us-east-1: a key with a space ('a b') is
# refused; the bundled engine is silent. The pattern is the one the service
# prints, read the same way (the class range +-. also admits a comma).
_pf_evhdr_ok(k) if {
	count(k) <= 512
	regex.match("^[!#$%&'*+-.^_`|~0-9a-zA-Z]+$", k)
}

violation contains make_diag_full("pf-events-target-http-header-name", "ERROR", name,
	sprintf("Properties.Targets.%d.HttpParameters.HeaderParameters", [t.index]),
	sprintf("Target '%s' header name '%s' is not a valid HTTP header name (up to 512 characters of letters, digits and !#$%%&'*+-.^_`|~); PutTargets fails with \"Map keys must satisfy constraint\"", [tid, k]),
	"Use a header name without spaces, colons or other separators, at most 512 characters",
	"https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_HttpParameters.html") if {
	some name in resources_of_type("AWS::Events::Rule")
	some t in flatten_list(name, "Properties.Targets")
	is_object(t.value)
	hp := object.get(t.value, "HttpParameters", null)
	is_object(hp)
	hs := object.get(hp, "HeaderParameters", null)
	is_object(hs)
	some k, _ in hs
	not startswith(k, "__")
	not _pf_evhdr_ok(k)
	tid := object.get(t.value, "Id", "<target>")
}
