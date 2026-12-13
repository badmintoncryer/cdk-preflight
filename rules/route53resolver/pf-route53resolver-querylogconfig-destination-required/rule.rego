package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-route53resolver-querylogconfig-destination-required", "ERROR", name,
	"Properties.DestinationArn",
	"DestinationArn is missing (CloudFormation marks it optional, the API does not)",
	"Set DestinationArn to the ARN of the CloudWatch Logs log group, S3 bucket or Firehose delivery stream that receives the query logs",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_CreateResolverQueryLogConfig.html") if {
	some name in resources_of_type("AWS::Route53Resolver::ResolverQueryLoggingConfig")
	not _pf_r53r_has(_pf_r53r_props(name), "DestinationArn")
}
