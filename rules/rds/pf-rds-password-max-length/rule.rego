package cdk_preflight

import rego.v1

# MasterUserPassword の上限はエンジンとリソースの種類で違う。表にあるのは API で測ったものだけ
# （2026-12-10 us-east-1、CreateDBInstance / CreateDBCluster の同期の拒否）。mariadb / oracle / sqlserver / db2 は
# 測っていないので判定しない。aurora-postgresql の 99 は RDS for PostgreSQL の 128 より短い。
_pf_rdspwmax := {
	["AWS::RDS::DBInstance", "postgres"]: 128,
	["AWS::RDS::DBInstance", "mysql"]: 41,
	["AWS::RDS::DBCluster", "aurora-mysql"]: 41,
	["AWS::RDS::DBCluster", "aurora-postgresql"]: 99,
}

violation contains make_diag_full("pf-rds-password-max-length", "ERROR", name,
	"Properties.MasterUserPassword",
	sprintf("MasterUserPassword is %v characters; engine %v allows at most %v (\"The parameter MasterUserPassword is not a valid password because it is longer than %v characters.\")", [count(pw), e, mx, mx]),
	sprintf("Shorten the password to %v characters or fewer, or set ManageMasterUserPassword: true and leave MasterUserPassword out so RDS keeps a generated password in Secrets Manager. The limit cannot be raised.", [mx]),
	"https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBCluster.html") if {
	some rtype in {"AWS::RDS::DBInstance", "AWS::RDS::DBCluster"}
	some name in resources_of_type(rtype)
	e := _pf_rds_engine(name)
	mx := _pf_rdspwmax[[rtype, _pf_rds_family(name)]]
	pw := resolve(name, "Properties.MasterUserPassword")
	is_string(pw)
	not input.resources[pw]
	count(pw) > mx
}
