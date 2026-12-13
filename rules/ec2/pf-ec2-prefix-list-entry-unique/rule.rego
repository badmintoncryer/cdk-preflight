package cdk_preflight

import rego.v1

# Found by the emulator sweep (2026-12-13). Only literal CIDRs written identically are
# compared; AWS's own normalisation of other spellings is not assumed.
_pf_ec2plu_cidr(name, i) := c if {
	c := _pf_lit(name, sprintf("Properties.Entries.%d.Cidr", [i]))
	is_string(c)
}

violation contains make_diag_full("pf-ec2-prefix-list-entry-unique", "ERROR", name,
	sprintf("Properties.Entries.%d.Cidr", [j]),
	sprintf("CIDR %s is listed twice in Entries (\"CIDR (%s) is a duplicate.\")", [c, c]),
	"List each CIDR once",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-prefixlist.html") if {
	some name in resources_of_type("AWS::EC2::PrefixList")
	_pf_static_list(name, "Properties.Entries")
	entries := flatten_list(name, "Properties.Entries")
	some i, j
	entries[i]
	entries[j]
	i < j
	c := _pf_ec2plu_cidr(name, j)
	_pf_ec2plu_cidr(name, i) == c
}
