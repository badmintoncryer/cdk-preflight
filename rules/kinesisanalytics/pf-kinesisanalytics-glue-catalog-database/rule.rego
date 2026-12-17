package cdk_preflight

import rego.v1

_pf_kingcd_url := "https://docs.aws.amazon.com/managed-flink/latest/apiv2/API_CatalogConfiguration.html"

_pf_kingcd_catalog(name) := c if {
	z := _pf_kinlib_obj(_pf_kinlib_appcfg(name), "ZeppelinApplicationConfiguration")
	c := _pf_kinlib_obj(z, "CatalogConfiguration")
	not _pf_kingcd_intrinsic(c)
}

_pf_kingcd_intrinsic(o) if {
	some k, _ in o
	startswith(k, "Fn::")
}

_pf_kingcd_intrinsic(o) if _pf_kinlib_has(o, "Ref")

# the preprocessed document's markers for Ref / GetAtt / Sub / Fn::If ({"__kind"}, {"__dynamic"}, {"__conditional"})
_pf_kingcd_intrinsic(o) if {
	some k, _ in o
	startswith(k, "__")
}

violation contains make_diag_full("pf-kinesisanalytics-glue-catalog-database", "ERROR", name,
	"Properties.ApplicationConfiguration.ZeppelinApplicationConfiguration.CatalogConfiguration.GlueDataCatalogConfiguration",
	"GlueDataCatalogConfiguration has no DatabaseARN; CreateApplication fails with \"Value null at 'applicationConfiguration.zeppelinApplicationConfiguration.catalogConfiguration.glueDataCatalogConfiguration.databaseARN' failed to satisfy constraint: Member must not be null\"",
	"Name the Glue database with DatabaseARN, or drop CatalogConfiguration",
	_pf_kingcd_url) if {
	some name in resources_of_type("AWS::KinesisAnalyticsV2::Application")
	g := _pf_kinlib_obj(_pf_kingcd_catalog(name), "GlueDataCatalogConfiguration")
	not _pf_kingcd_intrinsic(g)
	not _pf_kinlib_has(g, "DatabaseARN")
}

violation contains make_diag_full("pf-kinesisanalytics-glue-catalog-database", "ERROR", name,
	"Properties.ApplicationConfiguration.ZeppelinApplicationConfiguration.CatalogConfiguration",
	"CatalogConfiguration has no GlueDataCatalogConfiguration; CreateApplication fails with \"Value null at 'applicationConfiguration.zeppelinApplicationConfiguration.catalogConfiguration.glueDataCatalogConfiguration' failed to satisfy constraint: Member must not be null\"",
	"Give CatalogConfiguration a GlueDataCatalogConfiguration with a DatabaseARN, or drop CatalogConfiguration",
	_pf_kingcd_url) if {
	some name in resources_of_type("AWS::KinesisAnalyticsV2::Application")
	c := _pf_kingcd_catalog(name)
	not _pf_kinlib_has(c, "GlueDataCatalogConfiguration")
}
