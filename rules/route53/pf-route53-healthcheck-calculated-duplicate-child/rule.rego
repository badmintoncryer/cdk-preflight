package cdk_preflight

import rego.v1

# CALCULATED ヘルスチェックの ChildHealthChecks に同じ子を 2 回書くと、CreateHealthCheck が
# "Calculated health checks must not have duplicate child health check IDs." で拒否する
# （HealthThreshold の有無に関係なく。2026-12-09 us-east-1 で実測）。
# 同じ子 = 同じリテラル ID、または同じ論理 ID への Ref / Fn::GetAtt <id>.HealthCheckId。
# Fn::If の要素があると片方の枝が消えうるので、要素が全部デプロイされるリストだけを見る。
violation contains make_diag_full("pf-route53-healthcheck-calculated-duplicate-child", "ERROR", name,
	"Properties.HealthCheckConfig.ChildHealthChecks",
	sprintf("ChildHealthChecks lists %s more than once; a calculated health check must name each child once", [shown]),
	"Remove the repeated entry from ChildHealthChecks",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_HealthCheckConfig.html") if {
	some name in resources_of_type("AWS::Route53::HealthCheck")
	cfg := _pf_r53z_hcc(name)
	_pf_r53z_str(cfg, "Type") == "CALCULATED"
	kids := object.get(cfg, "ChildHealthChecks", [])
	_pf_countable_items(kids)
	keys := [k | some v in kids; k := _pf_r53hcdup_key(v)]
	count(keys) == count(kids)
	some i, k in keys
	some j, k2 in keys
	i < j
	k == k2
	shown := _pf_r53hcdup_show(k)
}

_pf_r53hcdup_key(v) := sprintf("lit:%s", [v]) if is_string(v)

_pf_r53hcdup_key(v) := sprintf("ref:%s", [id]) if {
	is_object(v)
	id := object.get(v, "__ref", null)
	is_string(id)
	object.get(v, "__kind", null) in {"resource", "getatt:HealthCheckId"}
}

_pf_r53hcdup_show(k) := sprintf("the health check %s", [substring(k, 4, -1)]) if startswith(k, "ref:")

_pf_r53hcdup_show(k) := sprintf("the id %s", [substring(k, 4, -1)]) if startswith(k, "lit:")
