package cdk_preflight

import rego.v1

_pf_bkrpfmt_values := {"CSV", "JSON"}

violation contains make_diag_full("pf-backup-report-plan-delivery-formats", "ERROR", name,
	sprintf("Properties.ReportDeliveryChannel.Formats.%d", [f.index]),
	sprintf("Report format %v is not CSV or JSON", [f.value]),
	"Use CSV, JSON or both (upper case); leave Formats out to get CSV",
	"https://docs.aws.amazon.com/aws-backup/latest/devguide/API_ReportDeliveryChannel.html") if {
	some name in resources_of_type("AWS::Backup::ReportPlan")
	some f in flatten_list(name, "Properties.ReportDeliveryChannel.Formats")
	is_string(f.value)
	not f.value in _pf_bkrpfmt_values
}
