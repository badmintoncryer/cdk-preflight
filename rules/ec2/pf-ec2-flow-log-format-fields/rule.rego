package cdk_preflight

import rego.v1

_pf_ec2flf_fields := {
	"version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol", "packets",
	"bytes", "start", "end", "action", "log-status", "vpc-id", "subnet-id", "instance-id", "tcp-flags", "type",
	"pkt-srcaddr", "pkt-dstaddr", "region", "az-id", "sublocation-type", "sublocation-id", "pkt-src-aws-service",
	"pkt-dst-aws-service", "flow-direction", "traffic-path", "ecs-cluster-arn", "ecs-cluster-name",
	"ecs-container-instance-arn", "ecs-container-instance-id", "ecs-container-id", "ecs-second-container-id",
	"ecs-service-name", "ecs-task-definition-arn", "ecs-task-arn", "ecs-task-id", "reject-reason", "resource-id",
	"encryption-status", "interface-type", "next-hop-interface-id", "next-hop-subnet-id", "next-hop-az-id",
	"next-hop-vpc-id", "next-hop-interface-type", "eks-cluster-arn", "eks-node-name", "eks-pod-name",
	"eks-pod-namespace", "eks-pod-uid", "eks-label-app", "eks-label-app-kubernetes-io-name",
	"eks-label-app-kubernetes-io-instance", "eks-label-app-kubernetes-io-version",
	"eks-label-app-kubernetes-io-component", "eks-label-app-kubernetes-io-managed-by", "eks-label-1",
	"eks-label-2", "eks-label-3", "eks-label-4",
}

# Transit gateway flow logs have a field set of their own (tgw-id, tgw-src-vpc-id,
# packets-lost-*, src-nat-addr, ...), which this list was never measured against, so
# the rule judges VPC, subnet and network interface flow logs only.
_pf_ec2flf_tgw(name) if {
	rt := _pf_lit(name, "Properties.ResourceType")
	rt in {"TransitGateway", "TransitGatewayAttachment"}
}

# One finding per unknown field. (This was a function until 2026-12-22: a LogFormat
# with two unknown fields made it produce two outputs, a runtime error that stopped
# every EC2 rule on the template.)
_pf_ec2flf_unknown(s) := {f |
	some tok in regex.find_n(`\$\{[^}]*\}`, s, -1)
	f := trim_suffix(trim_prefix(tok, "${"), "}")
	not f in _pf_ec2flf_fields
}

violation contains make_diag_full("pf-ec2-flow-log-format-fields", "WARN", name,
	"Properties.LogFormat",
	sprintf("LogFormat names the field '%s', which flow logs do not provide (\"Unknown fields provided\")", [f]),
	"Use only the documented ${field} names; check the log record fields table",
	_pf_ec2fl_url) if {
	some name in resources_of_type("AWS::EC2::FlowLog")
	not _pf_ec2flf_tgw(name)
	s := resolve(name, "Properties.LogFormat")
	is_string(s)
	some f in _pf_ec2flf_unknown(s)
}
