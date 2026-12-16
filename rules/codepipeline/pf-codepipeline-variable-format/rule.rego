package cdk_preflight

import rego.v1

# A pipeline variable name is letters, digits, at-sign, hyphen and underscore
# (no dot, unlike stage and action names) ...
violation contains make_diag_full("pf-codepipeline-variable-format", "ERROR", name,
	sprintf("Properties.Variables.%v.Name", [i]),
	sprintf("variable name '%v' has characters outside [A-Za-z0-9@_-]; CreatePipeline fails with \"Value at 'pipeline.variables.%d.member.name' failed to satisfy constraint: Member must satisfy regular expression pattern: [A-Za-z0-9@\\-_]+\"", [vn, i + 1]),
	"Use only letters, digits, at-sign, hyphen and underscore in the variable name (a dot is not allowed here)",
	"https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_PipelineVariableDeclaration.html") if {
	some name in resources_of_type("AWS::CodePipeline::Pipeline")
	vars := object.get(_pf_cplib_props(name), "Variables", [])
	is_array(vars)
	some i, v in vars
	_pf_cplib_plain(v)
	vn := _pf_cplib_get(v, "Name")
	_pf_cplib_lit(vn)
	vn != ""
	not regex.match(`^[A-Za-z0-9@_-]+$`, vn)
}

# ... and a DefaultValue, when written, is at least one character.
violation contains make_diag_full("pf-codepipeline-variable-format", "ERROR", name,
	sprintf("Properties.Variables.%v.DefaultValue", [i]),
	sprintf("variable '%v' has an empty DefaultValue; CreatePipeline fails with \"Value at 'pipeline.variables.%d.member.defaultValue' failed to satisfy constraint: Member must have length greater than or equal to 1\"", [vn, i + 1]),
	"Remove DefaultValue to make the variable required at start, or give it a non-empty default",
	"https://docs.aws.amazon.com/codepipeline/latest/APIReference/API_PipelineVariableDeclaration.html") if {
	some name in resources_of_type("AWS::CodePipeline::Pipeline")
	vars := object.get(_pf_cplib_props(name), "Variables", [])
	is_array(vars)
	some i, v in vars
	_pf_cplib_plain(v)
	_pf_cplib_get(v, "DefaultValue") == ""
	vn := object.get(v, "Name", "<unnamed>")
}
