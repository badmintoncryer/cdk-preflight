package cdk_preflight

import rego.v1

# 空の BackupPlanRule は CreateBackupPlan が "No rules are set" で拒否する（emulator-sweep で見つけ、
# 2026-12-13 に API で確認）。省略はエンジンのスキーマ検査の受け持ちなので、書かれた空のリストだけを見る。
violation contains make_diag_full("pf-backup-plan-rules-min-one", "ERROR", name,
	"Properties.BackupPlan.BackupPlanRule",
	"BackupPlanRule is an empty list: AWS Backup rejects a backup plan without rules",
	"Add at least one rule (RuleName, TargetBackupVault and a cron() ScheduleExpression); with CDK, call plan.addRule() or use BackupPlan.daily35DayRetention() and the other presets, which add one",
	"https://docs.aws.amazon.com/aws-backup/latest/devguide/API_BackupPlanInput.html") if {
	some name in resources_of_type("AWS::Backup::BackupPlan")
	bp := _pf_bklib_get(_pf_bklib_props(name), "BackupPlan")
	rules := _pf_bklib_get(bp, "BackupPlanRule")
	is_array(rules)
	count(rules) == 0
}
