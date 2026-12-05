package cdk_preflight

import rego.v1

_pf_ssmpt_url := "https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutParameter.html"

_pf_ssmpt_fix := "Set Tier: Advanced (or Intelligent-Tiering) for values over 4 KB and for parameter policies, and keep values under 8 KB"

_pf_ssmpt_tier(name) := t if {
	t := resolve(name, "Properties.Tier")
	is_string(t)
}

# An omitted Tier is not Standard: PutParameter "assigns the tier based on the
# current Parameter Store default tier configuration", which an account can set
# to Advanced or Intelligent-Tiering (API_PutParameter, "Using the Default Tier
# Configuration"). Only the 8192 ceiling holds for every tier, so the rest of an
# omitted-Tier parameter is a warning: it fails on an account whose default is
# Standard, the one the bench measured, and deploys on the others (#461).
_pf_ssmpt_no_tier(name) if {
	object.get(input.resources[name].properties, "Tier", "__pf_absent") == "__pf_absent"
}

_pf_ssmpt_standard(t) if t == "Standard"

_pf_ssmpt_value(name) := v if {
	v := resolve(name, "Properties.Value")
	is_string(v)
}

violation contains make_diag_full("pf-ssm-parameter-tier", "ERROR", name,
	"Properties.Value",
	sprintf("Value is %d characters but tier %s allows 4096; PutParameter fails with \"Standard tier parameters support a maximum parameter value of 4096 characters.\"", [count(v), t]),
	_pf_ssmpt_fix, _pf_ssmpt_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	t := _pf_ssmpt_tier(name)
	_pf_ssmpt_standard(t)
	v := _pf_ssmpt_value(name)
	count(v) > 4096
}

violation contains make_diag_full("pf-ssm-parameter-tier", "ERROR", name,
	"Properties.Value",
	sprintf("Value is %d characters but every tier allows at most 8192; PutParameter fails with \"Advanced-tier parameters support a maximum parameter value of 8192 characters.\"", [count(v)]),
	_pf_ssmpt_fix, _pf_ssmpt_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	not _pf_ssmpt_explicit_standard(name)
	v := _pf_ssmpt_value(name)
	count(v) > 8192
}

_pf_ssmpt_explicit_standard(name) if _pf_ssmpt_standard(_pf_ssmpt_tier(name))

violation contains make_diag_full("pf-ssm-parameter-tier", "ERROR", name,
	"Properties.Policies",
	sprintf("parameter policies need the advanced tier but Tier is %s; PutParameter fails with \"You can't assign parameter policies to a standard-parameter tier.\"", [t]),
	_pf_ssmpt_fix, _pf_ssmpt_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	t := _pf_ssmpt_tier(name)
	_pf_ssmpt_standard(t)
	object.get(input.resources[name].properties, "Policies", "__pf_absent") != "__pf_absent"
}

violation contains make_diag_full("pf-ssm-parameter-tier", "WARN", name,
	"Properties.Value",
	sprintf("Value is %d characters and Tier is omitted; on an account whose default parameter tier is Standard PutParameter fails with \"Standard tier parameters support a maximum parameter value of 4096 characters.\"", [count(v)]),
	_pf_ssmpt_fix, _pf_ssmpt_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	_pf_ssmpt_no_tier(name)
	v := _pf_ssmpt_value(name)
	count(v) > 4096
}

violation contains make_diag_full("pf-ssm-parameter-tier", "WARN", name,
	"Properties.Policies",
	"parameter policies need the advanced tier and Tier is omitted; on an account whose default parameter tier is Standard PutParameter fails with \"You can't assign parameter policies to a standard-parameter tier.\"",
	_pf_ssmpt_fix, _pf_ssmpt_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	_pf_ssmpt_no_tier(name)
	object.get(input.resources[name].properties, "Policies", "__pf_absent") != "__pf_absent"
}
