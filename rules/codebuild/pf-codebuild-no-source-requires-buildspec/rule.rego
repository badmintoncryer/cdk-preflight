package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-codebuild-no-source-requires-buildspec", "ERROR", name,
	"Properties.Source.BuildSpec",
	"Source.Type is NO_SOURCE but no BuildSpec is set; CreateProject fails with \"a buildspec is required for source type NO_SOURCE\"",
	"Set Source.BuildSpec to an inline buildspec (there is no source to read buildspec.yml from)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-codebuild-project-source.html") if {
	some name in resources_of_type("AWS::CodeBuild::Project")
	s := _pf_codebuildlib_source(name)
	_pf_codebuildlib_str(s, "Type") == "NO_SOURCE"
	not _pf_codebuildlib_has(s, "BuildSpec")
}

violation contains make_diag_full("pf-codebuild-no-source-requires-buildspec", "ERROR", name,
	"Properties.Source.BuildSpec",
	"Source.Type is NO_SOURCE and BuildSpec is empty; CreateProject fails with \"a buildspec is required for source type NO_SOURCE\"",
	"Set Source.BuildSpec to an inline buildspec (there is no source to read buildspec.yml from)",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-codebuild-project-source.html") if {
	some name in resources_of_type("AWS::CodeBuild::Project")
	s := _pf_codebuildlib_source(name)
	_pf_codebuildlib_str(s, "Type") == "NO_SOURCE"
	_pf_codebuildlib_str(s, "BuildSpec") == ""
}
