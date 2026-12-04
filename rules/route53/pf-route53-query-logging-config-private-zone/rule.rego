package cdk_preflight

import rego.v1

# Query logging is for public hosted zones only. The zone is judged only when
# HostedZoneId references a HostedZone in the same template whose VPCs list is
# written without Fn::If (a zone with VPCs is private).
violation contains make_diag_full("pf-route53-query-logging-config-private-zone", "ERROR", name,
	"Properties.HostedZoneId",
	sprintf("hosted zone '%s' is private (it has VPCs); Route 53 offers query logging on public hosted zones only", [z]),
	"Point the query logging configuration at a public hosted zone, or drop it (use Resolver query logging for VPC queries)",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_CreateQueryLoggingConfig.html") if {
	some name in resources_of_type("AWS::Route53::QueryLoggingConfig")
	z := resolve(name, "Properties.HostedZoneId")
	is_string(z)
	z in resources_of_type("AWS::Route53::HostedZone")
	v := object.get(_pf_r53z_props(z), "VPCs", [])
	is_array(v)
	_pf_unconditional_items(v)
	count(v) > 0
}
