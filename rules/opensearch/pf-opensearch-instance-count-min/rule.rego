package cdk_preflight

import rego.v1

# InstanceCount is the number of data nodes, and a domain needs at least one.
# CreateDomain refuses 0 (and anything below) with "Instance Count should be
# greater than 0." before it builds anything. The registry schema has no minimum
# for it, so the engine passes the template.
violation contains make_diag_full("pf-opensearch-instance-count-min", "ERROR", name,
	"Properties.ClusterConfig.InstanceCount",
	sprintf("InstanceCount %v leaves the domain without a data node; CreateDomain answers \"Instance Count should be greater than 0.\"", [n]),
	"Set InstanceCount to 1 or more (with ZoneAwarenessEnabled, at least one per Availability Zone)",
	"https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_ClusterConfig.html") if {
	some name in _pf_os_domains
	n := _pf_os_num(_pf_os_opt(name, "ClusterConfig", "InstanceCount"))
	n < 1
}
