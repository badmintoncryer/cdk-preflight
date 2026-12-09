package cdk_preflight

import rego.v1

# EventBridge replaces every <placeholder> of an InputTemplate with null and
# parses the result as JSON ("Invalid InputTemplate for target t1 : [Source:
# (String)"got null"; line: 1, column: 1]"). Measured 2026-12-09,
# events:PutTargets, us-east-1: 'hello', 'got <k>', 'x<k>', "'a'" and '{"a":1} x'
# are refused; '"got <k>"', '<k>', '{"a": <k>}', '[1,2]', '123', 'true' and even
# '"a" "b"' are accepted (the parser reads a stream of JSON values). Only the
# first value is judged here: after the substitution, the template must start
# with something a JSON value can start with. A template that starts like JSON
# and goes wrong later is left alone.
_pf_evitj_starts_like_json(s) if regex.match(`^\s*(\{|\[|"|-?[0-9]|true\b|false\b|null\b)`, s)

violation contains make_diag_full("pf-events-input-template-json", "ERROR", name,
	path,
	sprintf("Target '%s' InputTemplate '%s' is not JSON once its placeholders are replaced; PutTargets fails with \"Invalid InputTemplate for target %s\"", [tid, tp, tid]),
	"Quote a text template (\"Instance <instance> changed\") or write a JSON object ({\"instance\": <instance>})",
	"https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-transform-target-input.html") if {
	some name in resources_of_type("AWS::Events::Rule")
	some t in flatten_list(name, "Properties.Targets")
	is_object(t.value)
	path := sprintf("Properties.Targets.%d.InputTransformer.InputTemplate", [t.index])
	tp := _pf_lit(name, path)
	is_string(tp)
	s := regex.replace(tp, `<[A-Za-z0-9_.\-]+>`, "null")
	trim_space(s) != ""
	not _pf_evitj_starts_like_json(s)
	tid := object.get(t.value, "Id", "<target>")
}
