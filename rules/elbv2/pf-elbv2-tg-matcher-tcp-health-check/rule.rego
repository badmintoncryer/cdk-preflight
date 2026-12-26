package cdk_preflight

import rego.v1

# A Matcher (HttpCode / GrpcCode) only applies to HTTP, HTTPS and gRPC health checks.
# With a TCP health check CreateTargetGroup fails with "Health check matchers are not
# supported for TCP health checks". HealthCheckProtocol defaults to TCP on TCP, TLS,
# UDP and TCP_UDP target groups (measured: each of the four with a Matcher and no
# HealthCheckProtocol was rejected with the same message). GENEVE has its own rule
# (pf-elbv2-tg-matcher-range-geneve).

_pf_elbtmtc_fix := "Remove Matcher, or set HealthCheckProtocol to HTTP or HTTPS (an NLB target group accepts HTTP health checks with a Matcher)"

_pf_elbtmtc_url := "https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_Matcher.html"

_pf_elbtmtc_tcp_hc(name) if _pf_elb_str(name, "HealthCheckProtocol") == "TCP"

_pf_elbtmtc_tcp_hc(name) if {
	_pf_elb_absent(name, "HealthCheckProtocol")
	_pf_elb_str(name, "Protocol") in {"TCP", "TLS", "UDP", "TCP_UDP"}
}

violation contains make_diag_full("pf-elbv2-tg-matcher-tcp-health-check", "ERROR", name,
	"Properties.Matcher",
	"Matcher is set but the effective health check protocol is TCP; CreateTargetGroup fails with \"Health check matchers are not supported for TCP health checks\"",
	_pf_elbtmtc_fix, _pf_elbtmtc_url) if {
	some name in _pf_elb_tgs
	_pf_elbtmtc_tcp_hc(name)
	_pf_elb_has(name, "Matcher")
	# An empty block counts as absent (#573).
	object.get(input.resources[name].properties, "Matcher", null) != {}
}
