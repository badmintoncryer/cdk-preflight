package cdk_preflight

import rego.v1

# 数値のオプションに数値として読めない値を書くと、CreateConfigurationTemplate / CreateEnvironment が拒否する
# （"Value is not a number" など）。Elastic Beanstalk は Java の数値の読み方をするので、"+5"、" 5"、"1e1"、"5."、
# "5d"、"NaN" は数値として通る。ここで鳴らすのは、数字を 1 つも含まない値（"NaN" / "Infinity" を除く）と、
# 数字の後ろに単位のような英字が付いた値（"600s"、"5m"。Java が読む d / f の接尾辞と e を含むものは除く）だけ。
# 空文字は判定しない。aws:elasticbeanstalk:environment:process の Port / HealthCheckTimeout はテンプレートの作成では
# 値を検査しない（2026-12-16 実測）ので対象外。

_pf_eb_opt_number_format_url := "https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/command-options-general.html"

_pf_eb_opt_number_format_keys := {
	"aws:autoscaling:asg|Cooldown",
	"aws:autoscaling:asg|MinSize",
	"aws:autoscaling:asg|MaxSize",
	"aws:autoscaling:launchconfiguration|RootVolumeSize",
	"aws:autoscaling:launchconfiguration|RootVolumeIOPS",
	"aws:autoscaling:launchconfiguration|RootVolumeThroughput",
	"aws:autoscaling:trigger|Period",
	"aws:autoscaling:trigger|EvaluationPeriods",
	"aws:autoscaling:trigger|LowerThreshold",
	"aws:autoscaling:trigger|UpperThreshold",
	"aws:autoscaling:updatepolicy:rollingupdate|MaxBatchSize",
	"aws:autoscaling:updatepolicy:rollingupdate|MinInstancesInService",
	"aws:ec2:instances|SpotMaxPrice",
	"aws:ec2:instances|SpotFleetOnDemandAboveBasePercentage",
	"aws:ec2:instances|SpotFleetOnDemandBase",
	"aws:elasticbeanstalk:cloudwatch:logs|RetentionInDays",
	"aws:elasticbeanstalk:cloudwatch:logs:health|RetentionInDays",
	"aws:elasticbeanstalk:command|Timeout",
	"aws:elasticbeanstalk:control|LaunchTimeout",
	"aws:elb:healthcheck|HealthyThreshold",
	"aws:elb:healthcheck|Interval",
	"aws:elb:healthcheck|Timeout",
	"aws:elb:healthcheck|UnhealthyThreshold",
	"aws:elb:listener|InstancePort",
	"aws:elb:policies|ConnectionSettingIdleTimeout",
	"aws:elb:policies|ConnectionDrainingTimeout",
	"aws:elb:policies|Stickiness Cookie Expiration",
}

_pf_eb_opt_number_format_bad(s) if {
	s != ""
	not regex.match(`[0-9]`, s)
	not regex.match(`^\s*[+-]?(NaN|Infinity)\s*$`, s)
}

_pf_eb_opt_number_format_bad(s) if {
	regex.match(`^[+-]?[0-9]*\.?[0-9]+[a-zA-Z]+$`, s)
	not regex.match(`^[+-]?[0-9]*\.?[0-9]+[dDfF]$`, s)
	not regex.match(`[eE]`, s)
}

violation contains make_diag_full("pf-elasticbeanstalk-opt-number-format", "ERROR", o.rn,
	sprintf("Properties.OptionSettings.%d.Value", [o.i]),
	sprintf("Option %s / %s is \"%s\", which is not a number; Elastic Beanstalk rejects the setting (\"Value is not a number\")", [o.ns, o.nm, o.s]),
	"Write the value as a plain number without a unit (seconds, minutes and GiB are implied by the option), for example \"600\" rather than \"600s\"", _pf_eb_opt_number_format_url) if {
	o := _pf_eblib_opt[_]
	_pf_eb_opt_number_format_keys[o.k]
	_pf_eb_opt_number_format_bad(o.s)
}
