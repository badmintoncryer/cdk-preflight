package cdk_preflight

import rego.v1

# The registry schema gives NumCacheNodes no minimum, so 0 (or a negative
# number) only fails at deploy time.

_pf_ecncnm_url := "https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_CreateCacheCluster.html"

_pf_ecncnm_fix := "Set NumCacheNodes to 1 or more (exactly 1 for Redis OSS and Valkey; Memcached takes up to 40 by default)"

violation contains make_diag_full("pf-elasticache-num-cache-nodes-min", "ERROR", name,
	"Properties.NumCacheNodes",
	sprintf("NumCacheNodes is %v; the deployment fails with \"The parameter NumCacheNodes must be provided and must be greater than 0.\"", [n]),
	_pf_ecncnm_fix, _pf_ecncnm_url) if {
	some name in resources_of_type("AWS::ElastiCache::CacheCluster")
	n := _pf_num(name, "Properties.NumCacheNodes")
	n < 1
}
