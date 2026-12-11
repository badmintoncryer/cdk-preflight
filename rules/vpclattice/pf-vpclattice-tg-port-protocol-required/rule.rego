package cdk_preflight

import rego.v1

# Config.Port and Config.Protocol are optional in the schema because a LAMBDA
# target group has neither, but CreateTargetGroup rejects an INSTANCE, IP or ALB
# target group without them ("Config fields port|protocol|vpcIdentifier must not
# be null for INSTANCE Target Group"). A missing Config or VpcIdentifier is
# pf-vpclattice-tg-vpc-required.
violation contains make_diag_full("pf-vpclattice-tg-port-protocol-required", "ERROR", name,
	"Properties.Config.Port",
	sprintf("A %s target group needs Config.Port; CreateTargetGroup fails with \"Config fields port|protocol|vpcIdentifier must not be null for %s Target Group\"", [t, t]),
	"Set Config.Port to the port the targets listen on",
	"https://docs.aws.amazon.com/vpc-lattice/latest/APIReference/API_TargetGroupConfig.html") if {
	some name in _pf_vpcl_tgs
	t := _pf_vpcl_tgtype(name)
	t in {"INSTANCE", "IP", "ALB"}
	_pf_vpcl_has(name, "Properties.Config")
	not _pf_vpcl_has(name, "Properties.Config.Port")
}

violation contains make_diag_full("pf-vpclattice-tg-port-protocol-required", "ERROR", name,
	"Properties.Config.Protocol",
	sprintf("A %s target group needs Config.Protocol; CreateTargetGroup fails with \"Config fields port|protocol|vpcIdentifier must not be null for %s Target Group\"", [t, t]),
	"Set Config.Protocol to HTTP, HTTPS or TCP",
	"https://docs.aws.amazon.com/vpc-lattice/latest/APIReference/API_TargetGroupConfig.html") if {
	some name in _pf_vpcl_tgs
	t := _pf_vpcl_tgtype(name)
	t in {"INSTANCE", "IP", "ALB"}
	_pf_vpcl_has(name, "Properties.Config")
	not _pf_vpcl_has(name, "Properties.Config.Protocol")
}
