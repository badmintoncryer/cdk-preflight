package cdk_preflight

import rego.v1

# ActionTypeId.Owner is a closed, case-sensitive set; the registry schema leaves
# it an open string, so "aws" passes every check before CreatePipeline.
violation contains make_diag_full("pf-codepipeline-action-owner-enum", "ERROR", name,
	sprintf("Properties.Stages.%v.Actions.%v.ActionTypeId.Owner", [si, ai]),
	sprintf("action '%v' declares Owner '%v'; CreatePipeline fails with \"Value at 'pipeline.stages.%d.member.actions.%d.member.actionTypeId.owner' failed to satisfy constraint: Member must satisfy enum value set: [Custom, AWS, ThirdParty]\"", [an, owner, si + 1, ai + 1]),
	"Set Owner to exactly AWS, ThirdParty or Custom (the value is case-sensitive)",
	"https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_ActionTypeId.html") if {
	some name in resources_of_type("AWS::CodePipeline::Pipeline")
	some si, st in _pf_cplib_stages(name)
	some ai, a in _pf_cplib_actions(st)
	owner := _pf_cplib_get(_pf_cplib_tid(a), "Owner")
	_pf_cplib_lit(owner)
	not owner in {"AWS", "ThirdParty", "Custom"}
	an := object.get(a, "Name", "<unnamed>")
}
