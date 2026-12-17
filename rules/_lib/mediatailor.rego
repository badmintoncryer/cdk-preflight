package cdk_preflight

import rego.v1

# MediaTailor の共通読み方。

# Each output of a channel that is a literal object: {"path": "Properties.Outputs.<i>", "value": <object>}.
_pf_mediatailorlib_outputs(name) := [{"path": sprintf("Properties.Outputs.%d", [it.index]), "value": it.value} |
	some it in flatten_list(name, "Properties.Outputs")
	is_object(it.value)
	not _pf_marker(it.value)
]

# The channel's Tier: the literal, or BASIC when it is omitted (CreateChannel answers as for a BASIC channel).
_pf_mediatailorlib_tier(name) := t if {
	t := _pf_lit(name, "Properties.Tier")
} else := _pf_default("_lib/mediatailor", "Tier") if {
	props := input.resources[name].properties
	is_object(props)
	object.get(props, "Tier", "__pf_absent") == "__pf_absent"
}
