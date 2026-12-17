package cdk_preflight

import rego.v1

# A new cluster needs an admin password unless Secrets Manager manages it. A cluster
# restored from a snapshot (SnapshotIdentifier) takes the snapshot's credentials and is
# left alone, as is any template whose ManageMasterPassword cannot be read.
violation contains make_diag_full("pf-redshift-master-password-required", "ERROR", name,
	"Properties.MasterUserPassword",
	"The cluster has neither MasterUserPassword nor ManageMasterPassword: true; CreateCluster rejects it (\"You're trying to opt out of having Amazon Redshift manage your admin credentials with AWS Secrets Manager without setting your own admin password\"), which CloudFormation reports as \"Cluster ... Not Found\"",
	"Set ManageMasterPassword: true to let Secrets Manager hold the password, or pass MasterUserPassword from a secret ({{resolve:secretsmanager:...}}) rather than a literal",
	"https://docs.aws.amazon.com/redshift/latest/APIReference/API_CreateCluster.html") if {
	some name in resources_of_type("AWS::Redshift::Cluster")
	not _pf_redshiftlib_has(name, "MasterUserPassword")
	not _pf_redshiftlib_has(name, "SnapshotIdentifier")
	_pf_redshiftlib_false_or_absent(name, "ManageMasterPassword")
}
