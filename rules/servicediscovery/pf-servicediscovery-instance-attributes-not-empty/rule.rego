package cdk_preflight

import rego.v1

# InstanceAttributes はスキーマ上必須で、空のオブジェクトもスキーマは通すが、RegisterInstance が
# "RegisterInstanceRequest::Attributes cannot be empty" で拒否する（2026-12-13 実測）。
# 生のプロパティを読むので Fn::If / Ref のマーカー（キーを持つ）は空と見なされない。
violation contains make_diag_full("pf-servicediscovery-instance-attributes-not-empty", "ERROR", name,
	"Properties.InstanceAttributes",
	"InstanceAttributes is an empty object: RegisterInstance rejects an instance with no attributes",
	"Add the attributes the service's records need (AWS_INSTANCE_IPV4 for A, AWS_INSTANCE_IPV6 for AAAA, AWS_INSTANCE_PORT for SRV, AWS_INSTANCE_CNAME for CNAME); in an HTTP namespace any custom attribute such as {\"stage\": \"prod\"} is enough",
	"https://docs.aws.amazon.com/cloud-map/latest/api/API_RegisterInstance.html") if {
	some name in resources_of_type("AWS::ServiceDiscovery::Instance")
	a := _pf_sd_get(_pf_sd_props(name), "InstanceAttributes")
	is_object(a)
	count(a) == 0
}
