package cdk_preflight

import rego.v1

# The character set and the leading letter that CreateCluster's message states. The length
# end is left out: the engine schema already caps MasterUsername at 128 (and the API accepts
# 128 despite saying "less than 128"). PUBLIC in any case is pf-redshift-master-username-reserved-public,
# whose message the API answers for it instead of this one.
violation contains make_diag_full("pf-redshift-master-username-format", "ERROR", name,
	"Properties.MasterUsername",
	sprintf("MasterUsername '%s' is not lowercase, does not start with a letter, or uses a character outside a-z 0-9 _ + . @ -; CreateCluster rejects it (\"MasterUsername parameter must be lowercase, begin with a letter, contain only alphanumeric characters, underscore ('_'), plus sign ('+'), dot ('.'), at ('@'), or hyphen ('-')\")", [u]),
	"Use a lowercase name that starts with a letter, such as 'admin'; Redshift does not fold the case for you",
	"https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateCluster.html") if {
	some name in resources_of_type("AWS::Redshift::Cluster")
	u := _pf_lit(name, "Properties.MasterUsername")
	is_string(u)
	lower(u) != "public"
	not regex.match(`^[a-z][a-z0-9_+.@-]*$`, u)
}
