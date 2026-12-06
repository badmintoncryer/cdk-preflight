package cdk_preflight

import rego.v1

# UniversalTargetParameters.InvocationTimeoutSeconds: "Timeout in seconds for each invocation of the
# target (1-30, default 30). Must be a literal integer written as a string" (registry schema prose;
# the schema types it as a plain string). A JSONata expression or a reference is left alone.
violation contains make_diag_full("pf-eventsv2-subscriber-invocation-timeout", "ERROR", name,
	"Properties.InvokeConfiguration.UniversalTargetParameters.InvocationTimeoutSeconds",
	sprintf("InvocationTimeoutSeconds %v is outside 1-30; EventBridge rejects the subscriber", [t]),
	"Set InvocationTimeoutSeconds to a whole number of seconds from 1 to 30",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-eventsv2-subscriber-universaltargetparameters.html") if {
	some name in resources_of_type("AWS::EventsV2::Subscriber")
	t := _pf_lit(name, "Properties.InvokeConfiguration.UniversalTargetParameters.InvocationTimeoutSeconds")
	n := _pf_tonum(t)
	_pf_ev2it_out(n)
}

_pf_ev2it_out(n) if n < 1

_pf_ev2it_out(n) if n > 30
