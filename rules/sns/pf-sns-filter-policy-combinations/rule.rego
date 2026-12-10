package cdk_preflight

import rego.v1

# SNS caps a filter policy at 150 combinations: the product of the number of values in
# each key's array ("Filter policy is too complex"). Judged only for a flat policy (every
# key holds a literal array, no $or, no nested object), whose combination count is that
# product without interpretation; measured with both scopes (2026-12-09, Subscribe:
# 151 values under one key and 2 x 76 are rejected, 150 and 10 x 15 subscribe).
_pf_snsfc_sub contains [name, "Properties", sub] if {
	some name in resources_of_type("AWS::SNS::Subscription")
	sub := input.resources[name].properties
	is_object(sub)
}

_pf_snsfc_pol(sub) := pol if {
	pol := object.get(sub, "FilterPolicy", null)
	is_object(pol)
	not _pf_marker(pol)
}

_pf_snsfc_pol(sub) := pol if {
	raw := object.get(sub, "FilterPolicy", null)
	is_string(raw)
	pol := json.unmarshal(raw)
	is_object(pol)
}

_pf_snsfc_flat(pol) if {
	count(pol) > 0
	every k, v in pol {
		not startswith(k, "$")
		is_array(v)
		every x in v {
			not _pf_ll_marker(x)
		}
	}
}

violation contains make_diag_full("pf-sns-filter-policy-combinations", "ERROR", name,
	sprintf("%s.FilterPolicy", [path]),
	sprintf("FilterPolicy has %d combinations (the product of the number of values per key; maximum 150); Subscribe fails with \"Invalid parameter: Attributes Reason: FilterPolicy: Filter policy is too complex\"", [n]),
	"Reduce the values per key so that their product is at most 150, or split the subscription",
	"https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html") if {
	some [name, path, sub] in _pf_snsfc_sub
	pol := _pf_snsfc_pol(sub)
	_pf_snsfc_flat(pol)
	n := product([count(v) | some v in pol])
	n > 150
}
