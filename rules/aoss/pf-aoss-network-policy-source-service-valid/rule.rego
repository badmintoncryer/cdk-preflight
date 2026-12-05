package cdk_preflight

import rego.v1

# WARN: the accepted set comes from the docs, not from a measurement, and it grows. The network-access page
# names bedrock.amazonaws.com only; automatic semantic enrichment later added aoss.amazonaws.com, and this
# rule reported it as an error on a policy the docs prescribe. A value outside the set is a likely mistake
# (lambda.amazonaws.com was measured to fail), not a proven one.
_pf_aoss_source_services := {"aoss.amazonaws.com", "bedrock.amazonaws.com"}

violation contains make_diag_full("pf-aoss-network-policy-source-service-valid", "WARN", name,
	sprintf("%v.SourceServices", [p]),
	sprintf("SourceServices %v is not a service principal the docs list (aoss.amazonaws.com, bedrock.amazonaws.com); CreateSecurityPolicy answers \"Invalid SourceServices: [%v]\" for one it does not accept", [svc, svc]),
	"SourceServices takes AWS service principals that reach the collection privately (bedrock.amazonaws.com, aoss.amazonaws.com for automatic semantic enrichment); use SourceVPCEs for anything else",
	"https://docs.aws.amazon.com/opensearch-service/latest/developerguide/serverless-network.html") if {
	some name in _pf_aoss_net
	some [p, b] in _pf_aoss_blocks_at(name)
	some svc in _pf_aoss_strings(object.get(b, "SourceServices", []))
	not svc in _pf_aoss_source_services
}
