package cdk_preflight

import rego.v1

# An awslogs stream prefix that is empty or only spaces is refused at registration,
# on every launch type (measured on EC2 with " " and ""). A missing prefix is a
# different, Fargate-only constraint (pf-ecs-awslogs-fargate-missing-stream-prefix).
violation contains make_diag_full("pf-ecs-awslogs-stream-prefix-blank", "ERROR", name,
	sprintf("Properties.ContainerDefinitions.%d.LogConfiguration.Options.awslogs-stream-prefix", [c.index]),
	sprintf("Container '%s' sets awslogs-stream-prefix to a blank value; RegisterTaskDefinition fails with \"Log driver awslogs option 'awslogs-stream-prefix' should not be blank\"", [_pf_ecs_cname(c)]),
	"Set awslogs-stream-prefix to a non-blank value such as the service name, or remove the option on EC2 (Fargate requires it). With CDK, LogDrivers.awsLogs({ streamPrefix }) writes it",
	"https://docs.aws.amazon.com/AmazonECS/latest/developerguide/using_awslogs.html") if {
	some name in resources_of_type("AWS::ECS::TaskDefinition")
	some c in _pf_ecs_containers(name)
	base := sprintf("Properties.ContainerDefinitions.%d.LogConfiguration", [c.index])
	_pf_lit(name, sprintf("%s.LogDriver", [base])) == "awslogs"
	v := _pf_lit(name, sprintf("%s.Options.awslogs-stream-prefix", [base]))
	is_string(v)
	trim_space(v) == ""
}
