package cdk_preflight

import rego.v1

# "Creating a pipe with the same source and target resource is not
# permitted." (reported on both Source and Target). Measured 2026-12-17,
# pipes:CreatePipe, us-east-1, with one SQS queue as both ends. The check
# compares the two ARNs, so it is read on literal ARNs and on two references
# to the same resource of the template.
_pf_pipesame_url := "https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-pipes.html"

_pf_pipesame_same(name) := v if {
	v := _pf_pipeslib_literal(name, "Source")
	startswith(v, "arn:")
	v == _pf_pipeslib_literal(name, "Target")
}

_pf_pipesame_same(name) := id if {
	id := _pf_pipeslib_ref(name, "Source")
	id == _pf_pipeslib_ref(name, "Target")
	# the same attribute on both sides (a table's Ref and its StreamArn differ)
	json.marshal(input.resources[name].properties.Source) == json.marshal(input.resources[name].properties.Target)
}

violation contains make_diag_full("pf-pipes-source-target-same", "ERROR", name,
	"Properties.Target",
	sprintf("Source and Target are the same resource (%s); CreatePipe fails with \"Creating a pipe with the same source and target resource is not permitted.\"", [v]),
	"Send the events to a different resource than the one the pipe reads from",
	_pf_pipesame_url) if {
	some name in resources_of_type("AWS::Pipes::Pipe")
	v := _pf_pipesame_same(name)
}
