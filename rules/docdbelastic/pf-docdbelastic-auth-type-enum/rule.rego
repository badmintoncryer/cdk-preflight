package cdk_preflight

import rego.v1

_pf_dbeat_url := "https://docs.aws.amazon.com/documentdb/latest/developerguide/API_elastic_CreateCluster.html"

_pf_dbeat_fix := "Set AuthType to PLAIN_TEXT or SECRET_ARN (upper case, exactly)"

violation contains make_diag_full("pf-docdbelastic-auth-type-enum", "ERROR", name,
	"Properties.AuthType",
	sprintf("AuthType '%s' is not PLAIN_TEXT or SECRET_ARN; CreateCluster fails with \"Value '%s' at 'authType' failed to satisfy constraint: Member must satisfy enum value set: [PLAIN_TEXT, SECRET_ARN]\"", [a, a]),
	_pf_dbeat_fix, _pf_dbeat_url) if {
	some name in resources_of_type("AWS::DocDBElastic::Cluster")
	a := _pf_lit(name, "Properties.AuthType")
	is_string(a)
	not a in {"PLAIN_TEXT", "SECRET_ARN"}
}
