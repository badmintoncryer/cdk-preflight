package cdk_preflight

import rego.v1

# An Alertmanager definition with no content at all: empty, blank or comments
# only. The handler sends it as written and CreateAlertManagerDefinition
# rejects it before any parsing ("Malformed Alertmanager definition."), so this
# is not the root-key check: pf-aps-ws-am-config-root-key reads key lines and
# stays silent when there are none.
violation contains make_diag_full("pf-aps-ws-am-definition-not-empty", "ERROR", name,
	"Properties.AlertManagerDefinition",
	"AlertManagerDefinition is present but has no content (empty, blank or comments only); the Workspace handler fails with \"ValidationException: Malformed Alertmanager definition.\"",
	"Put the configuration under a top-level alertmanager_config: | block (a route with a default receiver and that receiver), or leave AlertManagerDefinition out altogether: an empty string does not mean \"no Alertmanager\"",
	"https://docs.aws.amazon.com/prometheus/latest/userguide/AMP-alertmanager-config.html") if {
	some name in resources_of_type("AWS::APS::Workspace")
	body := _pf_aps_str(name, "Properties.AlertManagerDefinition")
	not input.resources[body]
	every raw in split(body, "\n") {
		_pf_aps_amne_blank(trim_space(raw))
	}
}

_pf_aps_amne_blank(l) if l == ""

_pf_aps_amne_blank(l) if startswith(l, "#")
