package cdk_preflight

import rego.v1

# appliesTo に書けるのは principalTypes / resourceTypes / context だけ（実測 2026-12-13 の拒否文:
# "unknown field `bogusKey`, expected one of `resourceTypes`, `principalTypes`, `context`"）。
violation contains make_diag_full("pf-avp-schema-applies-to-unknown-key", "ERROR", name, "Properties.Schema.CedarJson",
	sprintf("appliesTo of action %v in namespace %v declares %v; Verified Permissions answers \"unknown field `%v`, expected one of `resourceTypes`, `principalTypes`, `context`\"", [a, nsname, k, k]),
	"Keep only principalTypes, resourceTypes and context in appliesTo; action groups go in the action's memberOf",
	"https://docs.cedarpolicy.com/schema/json-schema.html") if {
	some [name, nsname, a, d] in _pf_avpsch_acts
	is_object(d)
	ap := object.get(d, "appliesTo", null)
	is_object(ap)
	some k, _ in ap
	not k in {"principalTypes", "resourceTypes", "context"}
}
