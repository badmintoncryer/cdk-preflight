package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-route53resolver-querylogconfigassociation-ids-required", "ERROR", name,
	"Properties.ResourceId",
	"ResourceId is missing (CloudFormation marks it optional, the API does not)",
	"Set ResourceId to the ID of the VPC whose queries are logged",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_AssociateResolverQueryLogConfig.html") if {
	some name in resources_of_type("AWS::Route53Resolver::ResolverQueryLoggingConfigAssociation")
	not _pf_r53r_has(_pf_r53r_props(name), "ResourceId")
}

violation contains make_diag_full("pf-route53resolver-querylogconfigassociation-ids-required", "ERROR", name,
	"Properties.ResolverQueryLogConfigId",
	"ResolverQueryLogConfigId is missing (CloudFormation marks it optional, the API does not)",
	"Set ResolverQueryLogConfigId to the ID of the query logging configuration, for example a Ref to an AWS::Route53Resolver::ResolverQueryLoggingConfig",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_AssociateResolverQueryLogConfig.html") if {
	some name in resources_of_type("AWS::Route53Resolver::ResolverQueryLoggingConfigAssociation")
	not _pf_r53r_has(_pf_r53r_props(name), "ResolverQueryLogConfigId")
}
