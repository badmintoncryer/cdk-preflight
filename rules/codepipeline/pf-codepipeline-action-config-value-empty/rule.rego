package cdk_preflight

import rego.v1

# Each value of an action's Configuration map is at least one character (the
# upper bound, 50,000, does not fit in a template body). The registry schema
# types Configuration as an open object, so nothing checks it.
violation contains make_diag_full("pf-codepipeline-action-config-value-empty", "ERROR", name,
	sprintf("Properties.Stages.%v.Actions.%v.Configuration.%v", [si, ai, k]),
	sprintf("action '%v' sets Configuration.%v to an empty string; CreatePipeline fails with \"Value at 'pipeline.stages.%d.member.actions.%d.member.configuration' failed to satisfy constraint: Map value must satisfy constraint: [Member must have length less than or equal to 50000, Member must have length greater than or equal to 1]\"", [an, k, si + 1, ai + 1]),
	"Give the configuration key a value, or remove the key when the action does not need it",
	"https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_ActionDeclaration.html") if {
	some name in resources_of_type("AWS::CodePipeline::Pipeline")
	some si, st in _pf_cplib_stages(name)
	some ai, a in _pf_cplib_actions(st)
	cfg := _pf_cplib_get(a, "Configuration")
	_pf_cplib_plain(cfg)
	some k, v in cfg
	v == ""
	an := object.get(a, "Name", "<unnamed>")
}
