package cdk_preflight

import rego.v1

# Every AWS-owned action provider is published as version 1 only
# (ListActionTypes --action-owner-filter AWS, us-east-1, 2026-12-16: 25 types, all "1").
# Providers absent from _pf_cplib_aws_providers are not judged.
violation contains make_diag_full("pf-codepipeline-aws-action-version", "ERROR", name,
	sprintf("Properties.Stages.%v.Actions.%v.ActionTypeId.Version", [si, ai]),
	sprintf("action '%v' asks for version '%v' of the AWS provider '%v', which is published only as version 1; CreatePipeline fails with \"ActionType (Category: '%v', Provider: '%v', Owner: 'AWS', Version: '%v') in action '%v' is not available in region\"", [an, ver, prov, cat, prov, ver, an]),
	"Set Version to \"1\" for an AWS-owned action",
	"https://docs.aws.amazon.com/codepipeline/latest/userguide/actions-valid-providers.html") if {
	some name in resources_of_type("AWS::CodePipeline::Pipeline")
	some si, st in _pf_cplib_stages(name)
	some ai, a in _pf_cplib_actions(st)
	_pf_cplib_plain(a)
	tid := _pf_cplib_tid(a)
	_pf_oval(tid, "Owner") == "AWS"
	prov := _pf_oval(tid, "Provider")
	_pf_cplib_aws_providers[prov]
	ver := _pf_cplib_get(tid, "Version")
	_pf_awsver_not_one(ver)
	cat := object.get(tid, "Category", "<unset>")
	an := object.get(a, "Name", "<unnamed>")
}

_pf_awsver_not_one(v) if {
	_pf_cplib_lit(v)
	v != "1"
}

_pf_awsver_not_one(v) if {
	is_number(v)
	v != 1
}
