package cdk_preflight

import rego.v1

# 空文字の FullyQualifiedDomainName は「書いていない」にならない: エンドポイント型（HTTP / HTTPS /
# *_STR_MATCH / TCP）では IPAddress があっても CreateHealthCheck が
# "FATAL problem: DomainNameEmpty (Domain name is empty) encountered with ''" で拒否する（2026-12-09 us-east-1、
# 5 つの型すべてと IPAddress つきで実測）。他の型には FQDN そのものを禁じる別の拒否がある。
violation contains make_diag_full("pf-route53-healthcheck-fqdn-empty", "ERROR", name,
	"Properties.HealthCheckConfig.FullyQualifiedDomainName",
	sprintf("FullyQualifiedDomainName is an empty string on a %s health check; Route 53 rejects an empty domain name even when IPAddress is set", [t]),
	"Set FullyQualifiedDomainName to a domain name, or remove the property (use IPAddress alone)",
	"https://docs.aws.amazon.com/Route53/latest/APIReference/API_HealthCheckConfig.html") if {
	some name in resources_of_type("AWS::Route53::HealthCheck")
	cfg := _pf_r53z_hcc(name)
	t := _pf_r53z_str(cfg, "Type")
	t in _pf_r53z_endpoint_types
	_pf_r53z_str(cfg, "FullyQualifiedDomainName") == ""
}
