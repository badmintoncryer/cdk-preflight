package cdk_preflight

import rego.v1

# Measured 2026-12-09 us-east-1 with CreateUserPool: ESSENTIALS + AUDIT and
# ESSENTIALS + ENFORCED are rejected; LITE + AUDIT/ENFORCED and PLUS are
# accepted (LITE keeps the legacy advanced security add-on), and a pool with
# no UserPoolTier is created as PLUS. So the rule names ESSENTIALS only.

violation contains make_diag_full("pf-cognito-threat-protection-tier", "ERROR", name,
	"Properties.UserPoolAddOns.AdvancedSecurityMode",
	sprintf("UserPoolAddOns.AdvancedSecurityMode is %v but UserPoolTier is ESSENTIALS; the pool create fails with \"The following features need to be disabled for the ESSENTIALS pricing tier configured: Threat Protection\"", [m]),
	"Use UserPoolTier PLUS for threat protection, or set AdvancedSecurityMode to OFF",
	"https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cognito-userpool.html") if {
	some name in resources_of_type("AWS::Cognito::UserPool")
	resolve(name, "Properties.UserPoolTier") == "ESSENTIALS"
	m := resolve(name, "Properties.UserPoolAddOns.AdvancedSecurityMode")
	m in {"AUDIT", "ENFORCED"}
}
