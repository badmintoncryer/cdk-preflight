/**
 * Refresh tests for hand-written allow-lists over sets AWS keeps growing
 * (rules/_lists.yaml, AGENTS.md principle 8). Each list is checked against the
 * enum in the service's own API model, as the AWS SDK ships it: when a dependency
 * bump brings a value the list lacks, the test turns red and names it, so the
 * list grows before a rule rejects a value AWS accepts.
 *
 * The check is one-way. A list may hold more than the model (legacy spellings,
 * values CloudFormation accepts beyond the API enum); it may not hold less.
 */
import * as fs from 'fs';
import * as path from 'path';
import {
  AdjustmentType, MetricAggregationType, MetricStatistic, MetricType, PolicyType, ScalableDimension, ServiceNamespace,
} from '@aws-sdk/client-application-auto-scaling';
import { ComparisonOperator, StandardUnit, Statistic } from '@aws-sdk/client-cloudwatch';
import { EncryptionType, ImageTagMutability, ImageTagMutabilityExclusionFilterType, UpstreamRegistry } from '@aws-sdk/client-ecr';
import { Compatibility } from '@aws-sdk/client-glue';
import { Runtime } from '@aws-sdk/client-lambda';
import { HealthCheckRegion, HealthCheckType, ResourceRecordSet$, ResourceRecordSetRegion, RRType } from '@aws-sdk/client-route-53';
import { Event } from '@aws-sdk/client-s3';
import { EventType } from '@aws-sdk/client-sesv2';
import { CountryCode, TextTransformationType } from '@aws-sdk/client-wafv2';

const RULES = path.join(__dirname, '..', 'rules');

/** The string members of `<name> := { ... }` (or `[ ... ]`) in a rego file under rules/. */
export function regoSet(file: string, name: string): Set<string> {
  const src = fs.readFileSync(path.join(RULES, file), 'utf8');
  const at = new RegExp(`^${name} := [{[]`, 'm').exec(src);
  if (!at) throw new Error(`${name} not found in ${file}`);
  const open = at.index + at[0].length - 1;
  let depth = 0;
  let end = open;
  for (; end < src.length; end++) {
    if (src[end] === '{' || src[end] === '[') depth++;
    if ((src[end] === '}' || src[end] === ']') && --depth === 0) break;
  }
  return new Set([...src.slice(open, end).matchAll(/"([^"]*)"/g)].map((m) => m[1]));
}

function missing(file: string, name: string, model: Record<string, string>, retired: readonly string[] = []): string[] {
  const list = regoSet(file, name);
  return [...new Set(Object.values(model))].filter((v) => !list.has(v) && !retired.includes(v)).sort();
}

/**
 * Runtimes the SDK still lists but PublishLayerVersion rejects (its enum, quoted in
 * the rule's evidence, carries only the runtimes Lambda still supports). A runtime
 * that leaves that enum moves here; a new one has to go into the rule.
 */
const RETIRED_RUNTIMES = [
  'custom', 'dotnetcore1.0', 'dotnetcore2.0', 'dotnetcore2.1', 'dotnetcore3.1', 'go1.x', 'java8',
  'nodejs', 'nodejs10.x', 'nodejs12.x', 'nodejs14.x', 'nodejs4.3', 'nodejs4.3-edge', 'nodejs6.10', 'nodejs8.10',
  'provided', 'python2.7', 'python3.6', 'python3.7', 'ruby2.5', 'ruby2.7',
];

test.each([
  ['lambda/pf-lambda-layer-compatible-runtimes-enum/rule.rego', '_pf_llcr_known', Runtime, RETIRED_RUNTIMES],
  ['s3/pf-s3-notification-event-name/rule.rego', '_pf_s3nev_events', Event, []],
  ['route53/pf-route53-record-type-enum/rule.rego', '_pf_r53_rtypes', RRType, []],
  ['_lib/route53zone.rego', '_pf_r53z_hc_types', HealthCheckType, []],
  ['_lib/route53zone.rego', '_pf_r53z_checker_regions', HealthCheckRegion, []],
  ['_lib/route53.rego', '_pf_r53_regions', ResourceRecordSetRegion, []],
  ['_lib/ses.rego', '_pf_ses_event_types', EventType, []],
  ['glue/pf-glue-schema-compatibility/rule.rego', '_pf_glueschcompat_valid', Compatibility, []],
  ['cloudwatch/pf-cloudwatch-alarm-unit-enum/rule.rego', '_pf_cwunitenum_units', StandardUnit, []],
  ['cloudwatch/pf-cloudwatch-alarm-statistic-enum/rule.rego', '_pf_cwstatenum_values', Statistic, []],
  ['cloudwatch/pf-cloudwatch-alarm-comparison-operator-enum/rule.rego', '_pf_cwcmpenum_values', ComparisonOperator, []],
  ['ecr/pf-ecr-repository-enum/rule.rego', '_pf_ecrenum_mutability', ImageTagMutability, []],
  ['ecr/pf-ecr-repository-enum/rule.rego', '_pf_ecrenum_encryption', EncryptionType, []],
  ['ecr/pf-ecr-repository-enum/rule.rego', '_pf_ecrenum_filter_type', ImageTagMutabilityExclusionFilterType, []],
  ['applicationautoscaling/pf-appautoscaling-target-enum/rule.rego', '_pf_aasten_namespaces', ServiceNamespace, []],
  ['applicationautoscaling/pf-appautoscaling-target-enum/rule.rego', '_pf_aasten_dimensions', ScalableDimension, []],
  ['applicationautoscaling/pf-appautoscaling-policy-enum/rule.rego', '_pf_aaspen_policy_types', PolicyType, []],
  ['applicationautoscaling/pf-appautoscaling-policy-enum/rule.rego', '_pf_aaspen_adjustment_types', AdjustmentType, []],
  ['applicationautoscaling/pf-appautoscaling-policy-enum/rule.rego', '_pf_aaspen_aggregation_types', MetricAggregationType, []],
  ['applicationautoscaling/pf-appautoscaling-policy-enum/rule.rego', '_pf_aaspen_statistics', MetricStatistic, []],
  ['applicationautoscaling/pf-appautoscaling-policy-enum/rule.rego', '_pf_aaspen_metric_types', MetricType, []],
  ['wafv2/pf-wafv2-country-codes/rule.rego', '_pf_wafcc_codes', CountryCode, []],
  ['wafv2/pf-wafv2-enum/rule.rego', '_pf_wafenum_tt', TextTransformationType, []],
] as const)('%s %s carries every value of the service model', (file, name, model, retired) => {
  expect(missing(file, name, model as Record<string, string>, retired)).toEqual([]);
});

test('_lib/ecr.rego maps every pull through cache upstream registry of the service model', () => {
  // azure-container-registry and ecr are matched by pattern (<name>.azurecr.io, <account>.dkr.ecr.<region>.amazonaws.com).
  const known = new Set(['azure-container-registry', 'ecr',
    ...['_pf_ecrlib_ptc_secret_url', '_pf_ecrlib_ptc_open_url', '_pf_ecrlib_ptc_role_url'].flatMap((n) => [...regoSet('_lib/ecr.rego', n)])]);
  expect((Object.values(UpstreamRegistry) as string[]).filter((v) => !known.has(v)).sort()).toEqual([]);
});

/**
 * A routing policy is a member of ResourceRecordSet, not an enum value. A policy the rules do not know reads as
 * "no routing policy" and turns a valid record set into an error (GeoProximityLocation, then AZAffinity), so every
 * new member has to be placed: in the lists, or here as one that is not a policy.
 */
const NOT_A_ROUTING_POLICY = ['Name', 'Type', 'SetIdentifier', 'TTL', 'ResourceRecords', 'AliasTarget', 'HealthCheckId', 'TrafficPolicyInstanceId'];

test.each([
  ['_lib/route53.rego', '_pf_r53lib_policy_props', []],
  ['route53/pf-route53-routing-policy-exclusive/rule.rego', '_pf_r53_polx_props', []],
  // MultiValueAnswer has its own clauses in this rule: a false counts too.
  ['route53/pf-route53-set-identifier-pairing/rule.rego', '_pf_r53_sidp_props', ['MultiValueAnswer']],
] as const)('%s %s carries every routing policy of the service model', (file, name, elsewhere) => {
  const list = regoSet(file, name);
  const skip = new Set<string>([...NOT_A_ROUTING_POLICY, ...elsewhere]);
  expect(ResourceRecordSet$[4].filter((m) => !list.has(m) && !skip.has(m))).toEqual([]);
});

test('every retired runtime is still in the SDK model, so the exemption list does not rot', () => {
  const sdk = new Set(Object.values(Runtime) as string[]);
  expect(RETIRED_RUNTIMES.filter((r) => !sdk.has(r))).toEqual([]);
});
