package cdk_preflight

import rego.v1

# Over two Availability Zones the data nodes are split evenly, so CreateDomain
# refuses an odd InstanceCount: "You must choose an even number of data nodes
# for a two Availability Zone deployment". Three zones take any count from three
# up (4 over 3 deployed, see pf-opensearch-az-count-min), so only two is judged.
# A count below the zone count is pf-opensearch-az-count-min's finding.
violation contains make_diag_full("pf-opensearch-az-data-count-even", "ERROR", name,
	"Properties.ClusterConfig.InstanceCount",
	sprintf("%v data nodes over 2 Availability Zones; CreateDomain answers \"You must choose an even number of data nodes for a two Availability Zone deployment\"", [n]),
	"Use an even InstanceCount, or set ZoneAwarenessConfig.AvailabilityZoneCount to 3 (which takes any count from 3 up)",
	"https://docs.aws.amazon.com/opensearch-service/latest/developerguide/managedomains-multiaz.html") if {
	some name in _pf_os_domains
	_pf_os_on(name, "ClusterConfig", "ZoneAwarenessEnabled")
	_pf_osaze_az(name) == 2
	n := _pf_os_num(_pf_os_opt(name, "ClusterConfig", "InstanceCount"))
	n >= 2
	n % 2 == 1
}

_pf_osaze_az(name) := _pf_os_num(_pf_os_opt3(name, "ClusterConfig", "ZoneAwarenessConfig", "AvailabilityZoneCount"))

# ZoneAwarenessConfig omitted: CreateDomain spreads over two zones, except with
# Multi-AZ with Standby, where it takes three (both measured, see meta.yaml).
_pf_osaze_az(name) := _pf_default("pf-opensearch-az-data-count-even", "ZoneAwarenessConfig.AvailabilityZoneCount") if {
	_pf_os_missing(name, "ClusterConfig", "ZoneAwarenessConfig")
	_pf_os_off(name, "ClusterConfig", "MultiAZWithStandbyEnabled")
}
