package cdk_preflight

import rego.v1

# The Graviton families arrived with Elasticsearch 7.9: list-instance-type-details
# (us-east-1, 2026-12-10) returns none of them for Elasticsearch_7.8, 6.8 or 5.6
# and all sixteen for Elasticsearch_7.9, 7.10 and every OpenSearch version, and
# CreateDomain refuses the pair with "Invalid instance type: <type>". OR1 has its
# own rule (pf-opensearch-or1-min-version: it needs OpenSearch 2.11). A denylist
# on purpose: a family AWS adds later is a miss, never a false positive.
_pf_osgv_families := {
	"c6g", "c7g", "c8g", "i4g", "i8g", "i8ge", "im4gn", "m6g",
	"m7g", "m8g", "r6g", "r6gd", "r7g", "r7gd", "r8g", "r8gd",
}

violation contains make_diag_full("pf-opensearch-graviton-min-version", "ERROR", name,
	"Properties.ClusterConfig.InstanceType",
	sprintf("the Graviton family of %v arrived in Elasticsearch 7.9 but the domain asks for %v; CreateDomain answers \"Invalid instance type: %v\"", [t, v, t]),
	"Use Elasticsearch 7.9 or later (or an OpenSearch version), or an x86 family such as m5, r5 or c5 on this version",
	"https://docs.aws.amazon.com/opensearch-service/latest/developerguide/supported-instance-types.html") if {
	some name in _pf_os_domains
	t := _pf_lit(name, "Properties.ClusterConfig.InstanceType")
	_pf_os_family(t) in _pf_osgv_families
	v := _pf_lit(name, "Properties.EngineVersion")
	_pf_os_engine_num(v, "Elasticsearch") < 709
}
