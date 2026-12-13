package cdk_preflight

import rego.v1

# Found by the emulator sweep (2026-12-13): the engine and the pack let a rule number
# outside 1..32766 through, and CreateNetworkAclEntry refuses it.
_pf_ec2nrr_out(n) if n < 1

_pf_ec2nrr_out(n) if n > 32766

violation contains make_diag_full("pf-ec2-nacl-rule-number-range", "ERROR", name,
	"Properties.RuleNumber",
	sprintf("RuleNumber is %v (\"Value (%v) for parameter ruleNumber is invalid. Rulenumber must be in range 1..32766\")", [n, n]),
	"Use a rule number from 1 to 32766; 32767 is the reserved default rule",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-networkaclentry.html") if {
	some name in resources_of_type("AWS::EC2::NetworkAclEntry")
	n := _pf_lit(name, "Properties.RuleNumber")
	is_number(n)
	_pf_ec2nrr_out(n)
}
