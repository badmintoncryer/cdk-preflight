package cdk_preflight

import rego.v1

# The registry schema's pattern ^[0-9A-Za-z][A-Za-z0-9\-_]* has no end anchor,
# so CloudFormation lets a name such as "a.b" or "a b" through (only the first
# character is checked) and CreateCluster refuses it with the full-match form.
violation contains make_diag_full("pf-eks-cluster-name-charset", "ERROR", name,
	"Properties.Name",
	sprintf("Name %v holds a character other than letters, digits, hyphens and underscores (\"The parameter name contains invalid characters. It should conform to the regular expression \\\"^[0-9A-Za-z][A-Za-z0-9-_]*\\\"\")", [n]),
	"Use only letters, digits, hyphens and underscores, starting with a letter or digit (a dot or a space is the usual culprit)",
	"https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateCluster.html") if {
	some name in resources_of_type("AWS::EKS::Cluster")
	n := _pf_lit(name, "Properties.Name")
	is_string(n)
	not regex.match(`^[0-9A-Za-z][A-Za-z0-9_-]*$`, n)
}
