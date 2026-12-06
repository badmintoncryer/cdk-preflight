package cdk_preflight

import rego.v1

# AWS Backup publishes vault events to SNS as itself (backup.amazonaws.com), and the
# key policy of the AWS managed key alias/aws/sns cannot be changed to let it use
# the key. PutBackupVaultNotifications does not check this, so a vault whose
# Notifications topic is encrypted with that key deploys and then no event is ever
# delivered.
violation contains make_diag_full("pf-backup-vault-notification-aws-managed-key", "ERROR", name,
	"Properties.Notifications.SNSTopicArn",
	sprintf("Notifications go to topic '%s', which is encrypted with the AWS managed key alias/aws/sns; AWS Backup cannot use that key, so no vault event is ever delivered", [t]),
	"Leave the topic unencrypted, or encrypt it with a customer managed key whose key policy lets backup.amazonaws.com use it (kms:GenerateDataKey*, kms:Decrypt)",
	"https://docs.aws.amazon.com/aws-backup/latest/devguide/backup-notifications.html") if {
	some name in resources_of_type("AWS::Backup::BackupVault")
	t := resolve(name, "Properties.Notifications.SNSTopicArn")
	t in resources_of_type("AWS::SNS::Topic")
	k := resolve(t, "Properties.KmsMasterKeyId")
	is_string(k)
	_pf_amk_alias(k, "sns")
}
