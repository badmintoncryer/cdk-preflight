package cdk_preflight

import rego.v1

# A custom action type's Category is a closed, case-sensitive set; the registry
# schema leaves it an open string.
violation contains make_diag_full("pf-codepipeline-cat-category-enum", "ERROR", name,
	"Properties.Category",
	sprintf("Category '%v' is not an action category; CreateCustomActionType fails with \"Value at 'category' failed to satisfy constraint: Member must satisfy enum value set: [Approval, Deploy, Build, Test, Compute, Invoke, Source, Rule]\"", [c]),
	"Set Category to one of Source, Build, Test, Deploy, Invoke, Approval, Compute, Rule, spelled exactly (the value is case-sensitive)",
	"https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_CreateCustomActionType.html") if {
	some name in resources_of_type("AWS::CodePipeline::CustomActionType")
	c := _pf_cplib_get(_pf_cplib_props(name), "Category")
	_pf_cplib_lit(c)
	not c in {"Source", "Build", "Test", "Deploy", "Invoke", "Approval", "Compute", "Rule"}
}
