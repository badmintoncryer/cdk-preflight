package cdk_preflight

import rego.v1

# "The cluster must be in the same Region and account as the container association"
# (schema prose). CreateContainerAssociation answers "Cluster ARN region '...' does
# not match the API region '...'". Judged only when the ARN resolves to a string
# whose Region field is a literal Region name; data.cdk_preflight.deploy_region is
# injected only in enforce mode, so the rule stays silent otherwise. An Fn::If item or value is
# skipped: resolve() would pick one branch.

_pf_nfwca_region(s) := r if {
	is_string(s)
	parts := split(s, ":")
	count(parts) >= 6
	parts[0] == "arn"
	r := parts[3]
	regex.match(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`, r)
}

violation contains make_diag_full("pf-networkfirewall-container-association-cluster-region", "ERROR", name,
	sprintf("Properties.ContainerMonitoringConfigurations.%d.ClusterArn", [i]),
	sprintf("ClusterArn names Region %v but the container association deploys to %v; the cluster must be in the same Region", [r, reg]),
	"Reference an ECS or EKS cluster in the Region the container association deploys into",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-networkfirewall-containerassociation-containermonitoringconfiguration.html") if {
	some name in resources_of_type("AWS::NetworkFirewall::ContainerAssociation")
	reg := data.cdk_preflight.deploy_region
	is_string(reg)
	l := input.resources[name].properties.ContainerMonitoringConfigurations
	is_array(l)
	some i, it in l
	not _pf_ll_conditional(it)
	not _pf_ll_conditional(object.get(it, "ClusterArn", null))
	arn := resolve(name, sprintf("Properties.ContainerMonitoringConfigurations.%d.ClusterArn", [i]))
	r := _pf_nfwca_region(arn)
	r != reg
}
