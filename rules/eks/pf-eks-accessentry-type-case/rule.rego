package cdk_preflight

import rego.v1

# Only the case is judged: a value whose upper-case form is one of the types
# CreateAccessEntry lists. A type the list does not name yet is left alone,
# because the service adds types and the message would then name more.
_pf_aetype_known := {"EC2_LINUX", "EC2_WINDOWS", "FARGATE_LINUX", "HYBRID_LINUX", "EC2", "STANDARD"}

violation contains make_diag_full("pf-eks-accessentry-type-case", "ERROR", name,
	"Properties.Type",
	sprintf("Type %v must be written in upper case as %v (\"AccessEntry type must be one of [EC2_LINUX, EC2_WINDOWS, FARGATE_LINUX, HYBRID_LINUX, EC2, STANDARD]\")", [t, upper(t)]),
	sprintf("Write Type as %v - the API compares the type case-sensitively", [upper(t)]),
	"https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateAccessEntry.html") if {
	some name in resources_of_type("AWS::EKS::AccessEntry")
	t := _pf_lit(name, "Properties.Type")
	is_string(t)
	upper(t) in _pf_aetype_known
	t != upper(t)
}
