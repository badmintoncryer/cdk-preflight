package cdk_preflight

import rego.v1

_pf_ssmpv_url := "https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutParameter.html"

_pf_ssmpv_fix := "Remove {{ }} from the value, fill in an empty value, use a lowercase DataType, and give aws:ec2:image parameters a String value of the form ami-0123456789abcdef0"

_pf_ssmpv_value(name) := v if {
	v := resolve(name, "Properties.Value")
	is_string(v)
}

violation contains make_diag_full("pf-ssm-parameter-value", "ERROR", name,
	"Properties.Value",
	"Value contains {{ }}; PutParameter fails with \"Parameter value can't nest another parameter. Do not use \\\"{{}}\\\" in the value.\"",
	_pf_ssmpv_fix, _pf_ssmpv_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	v := _pf_ssmpv_value(name)
	regex.match("\\{\\{.*\\}\\}", v)
}

violation contains make_diag_full("pf-ssm-parameter-value", "ERROR", name,
	"Properties.Value",
	"Value is empty; PutParameter rejects values shorter than 1 character",
	_pf_ssmpv_fix, _pf_ssmpv_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	_pf_ssmpv_value(name) == ""
}

# The set of data types keeps growing (aws-service-spec 0.1.242 added boolean,
# integer, json and more), so the rule no longer holds a closed list: it judges
# only the measured mistake, a data type name written with capitals.
violation contains make_diag_full("pf-ssm-parameter-value", "ERROR", name,
	"Properties.DataType",
	sprintf("DataType '%s' has capital letters; data type names are all lowercase, and PutParameter fails with \"The following data type is not supported: %s. (Data type names are all lowercase.)\"", [d, d]),
	_pf_ssmpv_fix, _pf_ssmpv_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	d := _pf_lit(name, "Properties.DataType")
	is_string(d)
	regex.match("[A-Z]", d)
}

# The json data type is only for advanced parameters. Tier left out takes the
# account's default parameter tier, which is Standard unless the account changed
# the /ssm/parameter-store/default-parameter-tier setting; the template cannot
# tell, so this block is a WARN. Intelligent-Tiering and a reference stay silent.
_pf_ssmpv_standard_tier(name) if {
	p := input.resources[name].properties
	is_object(p)
	object.get(p, "Tier", "__pf_absent") == "__pf_absent"
}

_pf_ssmpv_standard_tier(name) if _pf_lit(name, "Properties.Tier") == "Standard"

violation contains make_diag_full("pf-ssm-parameter-value", "WARN", name,
	"Properties.DataType",
	"DataType json on a Standard tier parameter (Tier left out uses the account default, Standard unless changed); PutParameter fails with \"The json data type is only supported for advanced parameters.\"",
	"Set Tier to Advanced, or use DataType text", _pf_ssmpv_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	_pf_lit(name, "Properties.DataType") == "json"
	_pf_ssmpv_standard_tier(name)
}

violation contains make_diag_full("pf-ssm-parameter-value", "ERROR", name,
	"Properties.DataType",
	"DataType aws:ec2:image needs Type String; PutParameter fails with \"The aws:ec2:image data type is not supported for the following input type: StringList\"",
	_pf_ssmpv_fix, _pf_ssmpv_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	resolve(name, "Properties.DataType") == "aws:ec2:image"
	resolve(name, "Properties.Type") == "StringList"
}

violation contains make_diag_full("pf-ssm-parameter-value", "ERROR", name,
	"Properties.Value",
	sprintf("'%s' is not an AMI id (ami-...) but DataType is aws:ec2:image; the asynchronous AMI validation fails and the resource ends with \"Resource timed out waiting for completion\"", [v]),
	_pf_ssmpv_fix, _pf_ssmpv_url) if {
	some name in resources_of_type("AWS::SSM::Parameter")
	resolve(name, "Properties.DataType") == "aws:ec2:image"
	v := _pf_ssmpv_value(name)
	not regex.match("^ami-[0-9a-f]{8,17}$", v)
}
