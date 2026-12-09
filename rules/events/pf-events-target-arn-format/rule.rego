package cdk_preflight

import rego.v1

# PutTargets checks the shape of every ARN a target carries (Arn, RoleArn,
# DeadLetterConfig.Arn) and refuses one that is not an ARN with "Parameter <v>
# is not valid. Reason: Provided Arn is not in correct format." RoleArn is left
# out: the bundled engine already reports it (E1156, format AWS::IAM::Role.Arn).
# Measured
# 2026-12-09, events:PutTargets, us-east-1: a role name ('MyRole'), a queue
# name, a queue URL, 'ARN:aws:...' (upper case) and 'arn:aws:lambda' (three
# fields) are each refused, while a full lambda ARN of a function that does not
# exist is accepted. Only those two shapes are reported: the value does not
# start with "arn:", or it has fewer than the six colon-separated fields of an
# ARN. A reference (Ref, Fn::GetAtt) is not judged.
_pf_evarnf_fields := ["Arn", "DeadLetterConfig.Arn"]

_pf_evarnf_bad(v) if not startswith(v, "arn:")

_pf_evarnf_bad(v) if count(split(v, ":")) < 6

violation contains make_diag_full("pf-events-target-arn-format", "ERROR", name,
	path,
	sprintf("Target '%s' %s is '%s', which is not an ARN; PutTargets fails with \"Provided Arn is not in correct format\"", [tid, field, v]),
	"Give the full ARN (arn:aws:<service>:<region>:<account>:<resource>), for example with Fn::GetAtt <Resource>.Arn",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-properties-events-rule-target.html") if {
	some name in resources_of_type("AWS::Events::Rule")
	some t in flatten_list(name, "Properties.Targets")
	is_object(t.value)
	some field in _pf_evarnf_fields
	path := sprintf("Properties.Targets.%d.%s", [t.index, field])
	v := _pf_lit(name, path)
	is_string(v)
	_pf_evarnf_bad(v)
	tid := object.get(t.value, "Id", "<target>")
}
