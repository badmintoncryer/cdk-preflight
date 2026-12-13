package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-route53resolver-endpoint-securitygroups-not-empty", "ERROR", name,
	"Properties.SecurityGroupIds",
	"SecurityGroupIds is an empty list",
	"Add at least one security group of the endpoint's VPC that allows TCP and UDP on port 53 (inbound rules for an inbound endpoint, outbound rules for an outbound one)",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_CreateResolverEndpoint.html") if {
	some name in resources_of_type("AWS::Route53Resolver::ResolverEndpoint")
	sgs := _pf_r53r_arr(_pf_r53r_props(name), "SecurityGroupIds")
	count(sgs) == 0
}
