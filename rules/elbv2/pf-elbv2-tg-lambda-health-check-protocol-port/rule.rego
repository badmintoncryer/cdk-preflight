package cdk_preflight

import rego.v1

# A Lambda target group is health checked by invoking the function, so it takes no
# HealthCheckProtocol and no HealthCheckPort (HealthCheckPath and the timings are
# accepted). ProtocolVersion is accepted too (measured), unlike the emulator says.

_pf_elbtlhc_url := "https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_CreateTargetGroup.html"

violation contains make_diag_full("pf-elbv2-tg-lambda-health-check-protocol-port", "ERROR", name,
	"Properties.HealthCheckProtocol",
	"HealthCheckProtocol is set on a target group with TargetType lambda; CreateTargetGroup fails with \"Health check protocol cannot be set for target groups with target type 'lambda'\"",
	"Remove HealthCheckProtocol (and HealthCheckPort); a Lambda target group keeps only HealthCheckEnabled, HealthCheckPath and the interval, timeout and threshold settings",
	_pf_elbtlhc_url) if {
	some name in _pf_elb_tgs
	_pf_elb_str(name, "TargetType") == "lambda"
	_pf_elb_has(name, "HealthCheckProtocol")
}

violation contains make_diag_full("pf-elbv2-tg-lambda-health-check-protocol-port", "ERROR", name,
	"Properties.HealthCheckPort",
	"HealthCheckPort is set on a target group with TargetType lambda; CreateTargetGroup fails with \"Health check port cannot be set for target groups with target type 'lambda'\"",
	"Remove HealthCheckPort; a Lambda target group keeps only HealthCheckEnabled, HealthCheckPath and the interval, timeout and threshold settings",
	_pf_elbtlhc_url) if {
	some name in _pf_elb_tgs
	_pf_elb_str(name, "TargetType") == "lambda"
	_pf_elb_has(name, "HealthCheckPort")
}
