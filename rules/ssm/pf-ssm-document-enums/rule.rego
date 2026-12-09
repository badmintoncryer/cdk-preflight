package cdk_preflight

import rego.v1

_pf_ssmde_url := "https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ssm-document.html"

_pf_ssmde_fix := "Spell DocumentFormat as JSON, YAML or TEXT and DocumentType exactly as AWS does (Command, Automation, Session, ...)"

# The registry schema closes both properties with an enum and CloudFormation validates it before the
# handler runs; the bundled engine does not report it (measured 2026-12-09).
_pf_ssmde_formats := {"JSON", "YAML", "TEXT"}

# DocumentType gains members over time, so only a value that differs from a known member by case is judged.
_pf_ssmde_types := {
	"ApplicationConfiguration", "ApplicationConfigurationSchema", "Automation", "Automation.ChangeTemplate",
	"AutoApprovalPolicy", "ChangeCalendar", "CloudFormation", "Command", "DeploymentStrategy",
	"ManualApprovalPolicy", "Package", "Policy", "ProblemAnalysis", "ProblemAnalysisTemplate", "Session",
}

violation contains make_diag_full("pf-ssm-document-enums", "ERROR", name,
	"Properties.DocumentFormat",
	sprintf("DocumentFormat '%s' is not one of JSON, YAML, TEXT; CloudFormation rejects the template with \"DocumentFormat: %s is not a valid enum value\"", [v, v]),
	_pf_ssmde_fix, _pf_ssmde_url) if {
	some name in resources_of_type("AWS::SSM::Document")
	v := _pf_lit(name, "Properties.DocumentFormat")
	is_string(v)
	not v in _pf_ssmde_formats
}

violation contains make_diag_full("pf-ssm-document-enums", "ERROR", name,
	"Properties.DocumentType",
	sprintf("DocumentType '%s' should be spelled '%s'; CloudFormation rejects the template with \"DocumentType: %s is not a valid enum value\"", [v, t, v]),
	_pf_ssmde_fix, _pf_ssmde_url) if {
	some name in resources_of_type("AWS::SSM::Document")
	v := _pf_lit(name, "Properties.DocumentType")
	is_string(v)
	not v in _pf_ssmde_types
	some t in _pf_ssmde_types
	lower(t) == lower(v)
}
