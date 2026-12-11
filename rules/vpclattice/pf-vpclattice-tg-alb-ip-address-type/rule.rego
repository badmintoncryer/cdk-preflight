package cdk_preflight

import rego.v1

# An ALB target group takes the address type of its load balancer.
# CreateTargetGroup rejects Config.IpAddressType on Type ALB ("ALB Target Group
# does not support IP address type in config"); the schema does not tie
# IpAddressType to the type.
violation contains make_diag_full("pf-vpclattice-tg-alb-ip-address-type", "ERROR", name,
	"Properties.Config.IpAddressType",
	"An ALB target group takes no Config.IpAddressType; CreateTargetGroup fails with \"ALB Target Group does not support IP address type in config\"",
	"Drop Config.IpAddressType; the Application Load Balancer's own IP address type applies",
	"https://docs.aws.amazon.com/vpc-lattice/latest/APIReference/API_TargetGroupConfig.html") if {
	some name in _pf_vpcl_tgs_of("ALB")
	_pf_vpcl_has(name, "Properties.Config.IpAddressType")
}
