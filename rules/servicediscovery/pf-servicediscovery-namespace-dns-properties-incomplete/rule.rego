package cdk_preflight

import rego.v1

# DNS 名前空間の Properties.DnsProperties.SOA.TTL はスキーマでどの段も必須でないが、書き始めたら最後まで
# 書かないとハンドラが拒否する（2026-12-13 実測、Private と Public の両方）:
#   Properties: {}                 -> "Value null at 'properties.dnsProperties' failed to satisfy constraint: Member must not be null"
#   DnsProperties: {}              -> "Value null at 'properties.dnsProperties.sOA' failed to satisfy constraint: Member must not be null"
#   SOA: {}                        -> ハンドラの NullPointerException（SOA.getTTL() is null）
# 生のプロパティを読み、各段がリテラルのオブジェクトで次のキーが無いときだけ判定する。

_pf_sd_dnsprops_incomplete_types := ["AWS::ServiceDiscovery::PrivateDnsNamespace", "AWS::ServiceDiscovery::PublicDnsNamespace"]

_pf_sd_dnsprops_incomplete_obj(o, k) := v if {
	v := _pf_sd_get(o, k)
	is_object(v)
	not v.__kind
	not v.__dynamic
	not v.__conditional
}

violation contains make_diag_full("pf-servicediscovery-namespace-dns-properties-incomplete", "ERROR", name,
	"Properties.Properties",
	"Properties is set without DnsProperties: CloudFormation rejects a DNS namespace whose Properties has no DnsProperties.SOA.TTL",
	"Either remove Properties (the namespace then gets the default SOA TTL) or write the whole path: Properties: {DnsProperties: {SOA: {TTL: 60}}}",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-servicediscovery-privatednsnamespace.html") if {
	some t in _pf_sd_dnsprops_incomplete_types
	some name in resources_of_type(t)
	p := _pf_sd_dnsprops_incomplete_obj(_pf_sd_props(name), "Properties")
	not _pf_sd_dnsprops_incomplete_has(p, "DnsProperties")
}

violation contains make_diag_full("pf-servicediscovery-namespace-dns-properties-incomplete", "ERROR", name,
	"Properties.Properties.DnsProperties",
	"DnsProperties is set without SOA: CloudFormation rejects a DNS namespace whose DnsProperties has no SOA.TTL",
	"Either remove Properties (the namespace then gets the default SOA TTL) or write the whole path: DnsProperties: {SOA: {TTL: 60}}",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-servicediscovery-privatednsnamespace.html") if {
	some t in _pf_sd_dnsprops_incomplete_types
	some name in resources_of_type(t)
	p := _pf_sd_dnsprops_incomplete_obj(_pf_sd_props(name), "Properties")
	dp := _pf_sd_dnsprops_incomplete_obj(p, "DnsProperties")
	not _pf_sd_dnsprops_incomplete_has(dp, "SOA")
}

violation contains make_diag_full("pf-servicediscovery-namespace-dns-properties-incomplete", "ERROR", name,
	"Properties.Properties.DnsProperties.SOA",
	"SOA is set without TTL: the CloudFormation handler fails on a DNS namespace whose SOA has no TTL",
	"Set SOA.TTL (seconds, 0 to 2147483647; 15 to 60 is typical for service discovery) or remove Properties entirely",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-servicediscovery-privatednsnamespace.html") if {
	some t in _pf_sd_dnsprops_incomplete_types
	some name in resources_of_type(t)
	p := _pf_sd_dnsprops_incomplete_obj(_pf_sd_props(name), "Properties")
	dp := _pf_sd_dnsprops_incomplete_obj(p, "DnsProperties")
	soa := _pf_sd_dnsprops_incomplete_obj(dp, "SOA")
	not _pf_sd_dnsprops_incomplete_has(soa, "TTL")
}

_pf_sd_dnsprops_incomplete_has(o, k) if _pf_sd_get(o, k)
