package cdk_preflight

import rego.v1

violation contains make_diag_full("pf-backup-vault-lock-retention-days-range", "ERROR", name,
	"Properties.LockConfiguration.MinRetentionDays",
	sprintf("LockConfiguration.MinRetentionDays %v is below 1", [n]),
	"Set MinRetentionDays to 1 or more (up to 36500)",
	"https://docs.aws.amazon.com/aws-backup/latest/devguide/API_PutBackupVaultLockConfiguration.html") if {
	some name in resources_of_type("AWS::Backup::BackupVault")
	lc := _pf_bklib_get(_pf_bklib_props(name), "LockConfiguration")
	n := _pf_bklib_num(lc, "MinRetentionDays")
	n < 1
}

violation contains make_diag_full("pf-backup-vault-lock-retention-days-range", "ERROR", name,
	"Properties.LockConfiguration.MaxRetentionDays",
	sprintf("LockConfiguration.MaxRetentionDays %v is above 36500 (100 years)", [n]),
	"Set MaxRetentionDays to 36500 or less, or leave it out to put no upper limit on retention",
	"https://docs.aws.amazon.com/aws-backup/latest/devguide/API_PutBackupVaultLockConfiguration.html") if {
	some name in resources_of_type("AWS::Backup::BackupVault")
	lc := _pf_bklib_get(_pf_bklib_props(name), "LockConfiguration")
	n := _pf_bklib_num(lc, "MaxRetentionDays")
	n > 36500
}
