package cdk_preflight

import rego.v1

# The service enforces "Expected exactly one of [Weight, Region, Failover,
# GeoLocation, MultiValueAnswer, GeoProximityLocation, CidrRoutingConfig, or AZAffinity]".
# GeoProximityLocation is a CloudFormation property now (it was not when this rule was written);
# GeoLocation + GeoProximityLocation is rejected as "found more than one" (measured 2026-12-09).
# MultiValueAnswer counts whatever its value: CloudFormation forwards false, and Weight +
# MultiValueAnswer: false is rejected as "found more than one" (measured 2026-12-09).
_pf_r53_polx_props := ["Weight", "Region", "Failover", "GeoLocation", "GeoProximityLocation", "CidrRoutingConfig", "MultiValueAnswer", "AZAffinity"]

_pf_r53_polx_present(name, prop) if {
	resolve(name, sprintf("Properties.%s", [prop])) != null
}

_pf_r53_polx_policies(name) := ps if {
	ps := [p | some p in _pf_r53_polx_props; _pf_r53_polx_present(name, p)]
}

violation contains make_diag_full("pf-route53-routing-policy-exclusive", "ERROR", name,
	"Properties",
	sprintf("A record set can use only one routing policy, but %v are all specified", [ps]),
	"Keep exactly one of Weight, Region, Failover, GeoLocation, GeoProximityLocation, MultiValueAnswer, CidrRoutingConfig, or AZAffinity and split the rest into separate record sets",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-route53-recordset.html") if {
	some name in resources_of_type("AWS::Route53::RecordSet")
	ps := _pf_r53_polx_policies(name)
	count(ps) > 1
}
