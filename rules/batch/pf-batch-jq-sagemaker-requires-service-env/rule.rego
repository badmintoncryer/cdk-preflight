package cdk_preflight

import rego.v1

# Absent and an empty list are refused alike (an empty list measured
# 2026-12-10, found by the emulator sweep).
violation contains make_diag_full("pf-batch-jq-sagemaker-requires-service-env", "ERROR", name,
	"Properties.ServiceEnvironmentOrder",
	"a SAGEMAKER_TRAINING job queue has no ServiceEnvironmentOrder (\"Job queues of type SAGEMAKER_TRAINING must have serviceEnvironmentOrder.\")",
	"Attach a service environment through ServiceEnvironmentOrder",
	"https://docs.aws.amazon.com/batch/latest/userguide/create-sagemaker-job-queue.html") if {
	some name in resources_of_type("AWS::Batch::JobQueue")
	_pf_batch_qtype(name) == "SAGEMAKER_TRAINING"
	_pf_batch_no_service_env(name)
}

_pf_batch_no_service_env(name) if {
	not _pf_batch_has(name, "ServiceEnvironmentOrder")
}

_pf_batch_no_service_env(name) if {
	order := _pf_batch_get(name, "ServiceEnvironmentOrder")
	is_array(order)
	count(order) == 0
}
