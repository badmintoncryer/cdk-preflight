package cdk_preflight

import rego.v1

# The pipeline name is at most 100 characters ...
violation contains make_diag_full("pf-codepipeline-pipeline-name-charset", "ERROR", name,
	"Properties.Name",
	sprintf("the pipeline name is %d characters; CloudFormation fails with \"Value at 'name' failed to satisfy constraint: Member must have length less than or equal to 100\"", [count(pn)]),
	"Shorten the pipeline name to 100 characters or fewer, or leave Name out and let CloudFormation generate one",
	"https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_PipelineDeclaration.html") if {
	some name in resources_of_type("AWS::CodePipeline::Pipeline")
	pn := _pf_cplib_get(_pf_cplib_props(name), "Name")
	_pf_cplib_lit(pn)
	count(pn) > 100
}

# ... of letters, digits, dot, at-sign, hyphen and underscore.
violation contains make_diag_full("pf-codepipeline-pipeline-name-charset", "ERROR", name,
	"Properties.Name",
	sprintf("pipeline name '%v' has characters outside [A-Za-z0-9.@_-]; CloudFormation fails with \"Value at 'name' failed to satisfy constraint: Member must satisfy regular expression pattern: [A-Za-z0-9.@\\-_]+\"", [pn]),
	"Use only letters, digits, dot, at-sign, hyphen and underscore in the pipeline name (no spaces or slashes)",
	"https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_PipelineDeclaration.html") if {
	some name in resources_of_type("AWS::CodePipeline::Pipeline")
	pn := _pf_cplib_get(_pf_cplib_props(name), "Name")
	_pf_cplib_lit(pn)
	pn != ""
	not regex.match(`^[A-Za-z0-9.@_-]+$`, pn)
}
