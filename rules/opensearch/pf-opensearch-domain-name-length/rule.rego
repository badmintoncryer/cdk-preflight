package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-opensearch-domain-name-length", "ERROR", name,
	"Properties.DomainName",
	sprintf("DomainName is %v characters; CreateDomain answers \"Member must have length less than or equal to 28\"", [count(n)]),
	"Shorten the domain name to 28 characters or fewer",
	"https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_CreateDomain.html") if {
	some name in _pf_os_domains
	n := _pf_lit(name, "Properties.DomainName")
	is_string(n)
	count(n) > 28
}

# The lower bound. botocore stops a 2-character name client-side, but
# CloudFormation's handler sends it and the service answers with the model's
# length constraint. Read as a literal only: a Ref resolves to a logical id.
violation contains make_diag_full("pf-opensearch-domain-name-length", "ERROR", name,
	"Properties.DomainName",
	sprintf("DomainName is %v characters; CreateDomain answers \"Member must have length greater than or equal to 3\"", [count(n)]),
	"Use a domain name of 3 to 28 characters",
	"https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_CreateDomain.html") if {
	some name in _pf_os_domains
	n := _pf_lit(name, "Properties.DomainName")
	is_string(n)
	count(n) < 3
}
