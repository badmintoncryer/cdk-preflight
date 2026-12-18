package cdk_preflight

import rego.v1

# The registry schema describes SftpConfig.UserSecretId as "ARN or name of the secret", but
# CreateConnector only accepts a secret ARN (its pattern is arn:...:secretsmanager:...).
violation contains make_diag_full("pf-transfer-connector-secret-arn", "ERROR", name,
	"Properties.SftpConfig.UserSecretId",
	sprintf("SftpConfig.UserSecretId '%s' is not a secret ARN; CreateConnector fails with \"Member must satisfy regular expression pattern: arn:[\\w-]+:secretsmanager:...\"", [v]),
	"Pass the full ARN of the Secrets Manager secret (secret.secretArn in CDK, or Ref of an AWS::SecretsManager::Secret), not its name",
	"https://docs.aws.amazon.com/transfer/latest/APIReference/API_SftpConnectorConfig.html") if {
	some name in resources_of_type("AWS::Transfer::Connector")
	v := _pf_lit(name, "Properties.SftpConfig.UserSecretId")
	is_string(v)
	not startswith(v, "arn:")
}
