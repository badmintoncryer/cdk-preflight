package cdk_preflight

import rego.v1

# RegisterTargets checks the shape of each target Id against the target type before it
# looks anything up: an instance target group wants an instance id, an ip target group
# an IP address, a lambda target group a Lambda function ARN and an alb target group an
# Application Load Balancer ARN. Only literal ids are judged (a Ref / GetAtt / Sub is a
# marker object inside flatten_list), and each test is the loosest shape that the
# service rejected, so a well-formed id that does not exist is left to the deploy.

_pf_elbttif_url := "https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_TargetDescription.html"

_pf_elbttif_ids(name) := [{"index": it.index, "id": id} |
	some it in flatten_list(name, "Properties.Targets")
	id := object.get(it.value, "Id", null)
	is_string(id)
	not input.resources[id]
]

_pf_elbttif_ip(id) if regex.match(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`, id)

_pf_elbttif_ip(id) if contains(id, ":")

violation contains make_diag_full("pf-elbv2-tg-target-id-format", "ERROR", name,
	sprintf("Properties.Targets.%d.Id", [t.index]),
	sprintf("Target Id '%s' is not an instance id, but TargetType is instance; RegisterTargets fails with \"Instance ID '%s' is not valid\"", [t.id, t.id]),
	"Use the EC2 instance id (i-...) here, or set TargetType to ip for IP addresses", _pf_elbttif_url) if {
	some name in _pf_elb_tgs
	_pf_elb_str(name, "TargetType") == "instance"
	some t in _pf_elbttif_ids(name)
	not startswith(t.id, "i-")
}

violation contains make_diag_full("pf-elbv2-tg-target-id-format", "ERROR", name,
	sprintf("Properties.Targets.%d.Id", [t.index]),
	sprintf("Target Id '%s' is not an IP address, but TargetType is ip; RegisterTargets fails with \"The IP address '%s' is not a valid IPv4 address\"", [t.id, t.id]),
	"Use the target's IP address here, or set TargetType to instance for instance ids", _pf_elbttif_url) if {
	some name in _pf_elb_tgs
	_pf_elb_str(name, "TargetType") == "ip"
	some t in _pf_elbttif_ids(name)
	not _pf_elbttif_ip(t.id)
}

violation contains make_diag_full("pf-elbv2-tg-target-id-format", "ERROR", name,
	sprintf("Properties.Targets.%d.Id", [t.index]),
	sprintf("Target Id '%s' is not a Lambda function ARN, but TargetType is lambda; RegisterTargets fails with \"Invalid Lambda function ARN\"", [t.id]),
	"Use the function ARN (Fn::GetAtt <Function>.Arn), and add an AWS::Lambda::Permission for elasticloadbalancing.amazonaws.com before the target group registers it", _pf_elbttif_url) if {
	some name in _pf_elb_tgs
	_pf_elb_str(name, "TargetType") == "lambda"
	some t in _pf_elbttif_ids(name)
	not regex.match(`^arn:[a-z-]+:lambda:`, t.id)
}

violation contains make_diag_full("pf-elbv2-tg-target-id-format", "ERROR", name,
	sprintf("Properties.Targets.%d.Id", [t.index]),
	sprintf("Target Id '%s' is not a load balancer ARN, but TargetType is alb; RegisterTargets fails with \"'%s' is not a valid load balancer ARN\"", [t.id, t.id]),
	"Use the Application Load Balancer's ARN (Ref <LoadBalancer>) here", _pf_elbttif_url) if {
	some name in _pf_elb_tgs
	_pf_elb_str(name, "TargetType") == "alb"
	some t in _pf_elbttif_ids(name)
	not regex.match(`^arn:[a-z-]+:elasticloadbalancing:`, t.id)
}
