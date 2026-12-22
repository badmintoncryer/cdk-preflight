package cdk_preflight

import rego.v1

# Shared helpers for the Chime rules (rules/chime/pf-chime-*). Never emits diagnostics.

# The channel is certainly elastic: ElasticChannelConfiguration is written as a literal object.
_pf_chimelib_elastic(name) if {
	e := _pf_ll_raw(name, "Properties.ElasticChannelConfiguration")
	is_object(e)
	not _pf_ll_marker(e)
}
