package cdk_preflight

import rego.v1

_pf_smsn_url := "https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_CreateSecret.html"

_pf_smsn_fix := "Use only letters, digits and -/_+=.@ in Name (CreateSecret's own message also lists !, but rejects it)"

violation contains make_diag_full("pf-secretsmanager-secret-name", "ERROR", name,
	"Properties.Name",
	sprintf("'%s' contains characters outside [A-Za-z0-9-/_+=.@!]; CreateSecret fails with \"Invalid name. Must be a valid name containing alphanumeric characters, or any of the following: -/_+=.@!\"", [n]),
	_pf_smsn_fix, _pf_smsn_url) if {
	some name in resources_of_type("AWS::SecretsManager::Secret")
	n := _pf_lit(name, "Properties.Name")
	is_string(n)
	not regex.match("^[A-Za-z0-9/_+=.@!-]+$", n)
}

# "!" is in the list the error message gives, yet CreateSecret rejects it with a different message
# (measured 2026-12-10, API and CloudFormation).
violation contains make_diag_full("pf-secretsmanager-secret-name", "ERROR", name,
	"Properties.Name",
	sprintf("'%s' contains '!'; CreateSecret fails with \"You provided an invalid name for the secret.\" (although its other message lists ! as allowed)", [n]),
	_pf_smsn_fix, _pf_smsn_url) if {
	some name in resources_of_type("AWS::SecretsManager::Secret")
	n := _pf_lit(name, "Properties.Name")
	is_string(n)
	regex.match("^[A-Za-z0-9/_+=.@!-]+$", n)
	contains(n, "!")
}
