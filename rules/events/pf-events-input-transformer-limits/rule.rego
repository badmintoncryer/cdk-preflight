package cdk_preflight

import rego.v1

# InputPathsMap is capped at 100 entries and its keys must match
# [A-Za-z0-9_-]+ (1 to 256 characters); both are refused by the PutTargets request
# model, so the stack never reaches the service check. Measured 2026-09-07,
# events:PutTargets, us-east-1: 101 entries and a key of
# "aws.events.rule-name" each give "1 validation error detected", while 100
# entries and ordinary keys are accepted. Re-measured 2026-12-06 (us-east-1): the
# aws.events.rule-arn key is refused for its dots ("Map keys must satisfy
# constraint ... regular expression pattern: [A-Za-z0-9\_\-]+"), not as a reserved
# name, so the check is the key pattern. A key merely starting with "AWS" is accepted.
_pf_evitl_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-events-rule-inputtransformer.html"

_pf_evitl_maps(name) := pfv if {
	_pf_static_list(name, "Properties.Targets")
	pfv := [t |
	some t in flatten_list(name, "Properties.Targets")
	is_object(t.value)
	it := object.get(t.value, "InputTransformer", null)
	is_object(it)
	is_object(object.get(it, "InputPathsMap", null))
]
}

_pf_evitl_map(t) := t.value.InputTransformer.InputPathsMap

_pf_evitl_plain(pm) if {
	every k, v in pm {
		not startswith(k, "__")
	}
}

violation contains make_diag_full("pf-events-input-transformer-limits", "ERROR", name,
	sprintf("Properties.Targets.%d.InputTransformer.InputPathsMap", [t.index]),
	sprintf("InputPathsMap holds %d entries; PutTargets accepts at most 100", [count(pm)]),
	"Fold the extra paths into fewer placeholders",
	_pf_evitl_url) if {
	some name in resources_of_type("AWS::Events::Rule")
	some t in _pf_evitl_maps(name)
	pm := _pf_evitl_map(t)
	_pf_evitl_plain(pm)
	count(pm) > 100
}

violation contains make_diag_full("pf-events-input-transformer-limits", "ERROR", name,
	sprintf("Properties.Targets.%d.InputTransformer.InputPathsMap", [t.index]),
	sprintf("'%s' is not a valid InputPathsMap key (1 to 256 characters of A-Z, a-z, 0-9, _ and -); PutTargets fails with \"Map keys must satisfy constraint\"", [k]),
	"Name the placeholder with letters, digits, underscore and hyphen only (no dots, so not aws.events.*)",
	_pf_evitl_url) if {
	some name in resources_of_type("AWS::Events::Rule")
	some t in _pf_evitl_maps(name)
	some k, v in _pf_evitl_map(t)
	not startswith(k, "__")
	_pf_evitl_bad_key(k)
}

_pf_evitl_bad_key(k) if not regex.match(`^[A-Za-z0-9_-]{1,256}$`, k)
