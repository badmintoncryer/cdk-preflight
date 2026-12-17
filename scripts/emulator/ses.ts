/**
 * emulator-sweep の Amazon SES ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの SES リソースを、ハンドラーと同じ API で作る:
 *   AWS::SES::ConfigurationSet                 -> SES v2 CreateConfigurationSet、GetConfigurationSet で往復
 *   AWS::SES::ConfigurationSetEventDestination -> SES v2 CreateConfigurationSetEventDestination、GetConfigurationSetEventDestinations で往復
 *   AWS::SES::EmailIdentity                    -> SES v2 CreateEmailIdentity（+ PutEmailIdentityDkimAttributes /
 *                                                 PutEmailIdentityMailFromAttributes / PutEmailIdentityFeedbackAttributes）、GetEmailIdentity で往復
 *   AWS::SES::Template                         -> SES v2 CreateEmailTemplate、GetEmailTemplate で往復
 *   AWS::SES::ContactList                      -> SES v2 CreateContactList、GetContactList で往復
 *   AWS::SES::ReceiptRuleSet                   -> SES v1 CreateReceiptRuleSet、DescribeReceiptRuleSet で往復
 *   AWS::SES::ReceiptRule                      -> SES v1 CreateReceiptRule、DescribeReceiptRule で往復
 *   AWS::SES::ReceiptFilter                    -> SES v1 CreateReceiptFilter、ListReceiptFilters で往復
 * どの API を使うかは CloudFormation レジストリのスキーマの create ハンドラーの権限に従う（ConfigurationSet /
 * EventDestination / EmailIdentity / ContactList は v2、受信系は v1）。Template のハンドラーは v1 と v2 の両方の権限を
 * 持つが、Tags を送れるのは v2 だけなので v2 にする（本文なしの拒否は両方とも "Template must specify at least one of the
 * parts."、本物の AWS で 2026-12-17 に実測）。VdmAttributes と MailManager* は対象ルールが無いので写さない（MapperError）。
 *
 * 写し方（CloudFormation -> API）: 項目名はほぼ同じ。違うのは
 *   ConfigurationSet.Name -> ConfigurationSetName、
 *   EventDestination.Name -> EventDestinationName（トップレベル）、TopicARN -> TopicArn、IAMRoleARN -> IamRoleArn、
 *     DeliveryStreamARN -> DeliveryStreamArn、MatchingEventTypes / DimensionValueSource の v1 の綴り（send、renderingFailure、
 *     messageTag ...）は v2 の綴り（SEND、RENDERING_FAILURE、MESSAGE_TAG ...）に（CDK は v1 の綴りを書き、デプロイできる。
 *     それ以外の値は書かれたとおりに送ってサービスに判定させる）、
 *   EmailIdentity.ConfigurationSetAttributes.ConfigurationSetName -> ConfigurationSetName、DkimAttributes / MailFromAttributes /
 *     FeedbackAttributes は作成後の Put* 呼び出し、
 *   Template.Template.{TemplateName, SubjectPart, TextPart, HtmlPart} -> TemplateName と TemplateContent.{Subject, Text, Html}。
 * 名前は書かれたとおりに送る（名前の書式は変異で測る）。省略されたら CloudFormation と同じく生成する（論理 ID から決まる
 * 有効な名前）。名前がぶつからないよう、呼び出しの前後にエミュレータの SES の資源を全部消す（このファミリーはエミュレータを
 * 専有する前提）。
 *
 * 前提リソース: AWS::SNS::Topic（CreateTopic、KmsMasterKeyId / DisplayName は属性）、AWS::SNS::TopicPolicy（SetTopicAttributes
 * Policy）、AWS::Events::EventBus（CreateEventBus）、AWS::Lambda::Function（CreateFunction、テンプレートの名前だけを写し、
 * コードは 1 ファイルの python、実行ロールは接続ごとに 1 つの共有ロールという代役）、AWS::Lambda::Permission（AddPermission）を
 * エミュレータに作り、呼び出しの最後に消す（エミュレータの CreateReceiptRule は SNS トピックと Lambda 関数の有無を確かめる。
 * 1.0.1111 で実測）。AWS::IAM::Role は作らず、GetAtt Arn を形だけ合わせる。
 * 参照: SES の資源の Ref は名前（ReceiptRule は規則名）、Topic の Ref は ARN、EventBus / Function の Ref は名前、GetAtt Arn は ARN。
 * Fn::Sub / Fn::Join は擬似パラメータと上の参照だけ解く。未知のプロパティ・ほかのリソースタイプ・ほかの組み込み関数は
 * MapperError（黙って捨てない）。
 */
import { createHash } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateEventBusCommand, DeleteEventBusCommand, EventBridgeClient } from '@aws-sdk/client-eventbridge';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { AddPermissionCommand, CreateFunctionCommand, DeleteFunctionCommand, LambdaClient } from '@aws-sdk/client-lambda';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateReceiptFilterCommand, CreateReceiptRuleCommand, CreateReceiptRuleSetCommand, DeleteReceiptFilterCommand,
  DeleteReceiptRuleSetCommand, DescribeReceiptRuleCommand, DescribeReceiptRuleSetCommand, ListReceiptFiltersCommand,
  ListReceiptRuleSetsCommand, SESClient, SetActiveReceiptRuleSetCommand,
} from '@aws-sdk/client-ses';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateConfigurationSetCommand, CreateConfigurationSetEventDestinationCommand, CreateContactListCommand,
  CreateEmailIdentityCommand, CreateEmailTemplateCommand, DeleteConfigurationSetCommand, DeleteContactListCommand,
  DeleteEmailIdentityCommand, DeleteEmailTemplateCommand, GetConfigurationSetCommand, GetConfigurationSetEventDestinationsCommand,
  GetContactListCommand, GetEmailIdentityCommand, GetEmailTemplateCommand, ListConfigurationSetsCommand, ListContactListsCommand,
  ListEmailIdentitiesCommand, ListEmailTemplatesCommand, PutEmailIdentityDkimAttributesCommand, PutEmailIdentityFeedbackAttributesCommand,
  PutEmailIdentityMailFromAttributesCommand, SESv2Client,
} from '@aws-sdk/client-sesv2';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTopicCommand, DeleteTopicCommand, SetTopicAttributesCommand, SNSClient } from '@aws-sdk/client-sns';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { zipOne } from './s3-notification';

// ---------------------------------------------------------------- constants

const NS = 'AWS::SES::';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';

export type Kind = 'configurationset' | 'contactlist' | 'template' | 'emailidentity' | 'receiptruleset' | 'receiptrule' | 'receiptfilter' | 'eventdestination';
/** 作る順（同じ順位の中は参照の順）。 */
const KINDS: readonly Kind[] = ['configurationset', 'contactlist', 'template', 'emailidentity', 'receiptruleset', 'receiptrule', 'receiptfilter', 'eventdestination'];
export const KIND_OF: Readonly<Record<string, Kind>> = {
  [`${NS}ConfigurationSet`]: 'configurationset',
  [`${NS}ContactList`]: 'contactlist',
  [`${NS}Template`]: 'template',
  [`${NS}EmailIdentity`]: 'emailidentity',
  [`${NS}ReceiptRuleSet`]: 'receiptruleset',
  [`${NS}ReceiptRule`]: 'receiptrule',
  [`${NS}ReceiptFilter`]: 'receiptfilter',
  [`${NS}ConfigurationSetEventDestination`]: 'eventdestination',
};
const TOPIC = 'AWS::SNS::Topic';
const TOPIC_POLICY = 'AWS::SNS::TopicPolicy';
const EVENT_BUS = 'AWS::Events::EventBus';
const FUNCTION = 'AWS::Lambda::Function';
const PERMISSION = 'AWS::Lambda::Permission';
const ROLE = 'AWS::IAM::Role';
const PREREQ_TYPES = [TOPIC, TOPIC_POLICY, EVENT_BUS, FUNCTION, PERMISSION, ROLE];

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);
const lc = (id: string) => id.toLowerCase().replace(/[^a-z0-9]/g, '');
const hexOf = (id: string, n: number) => createHash('sha1').update(id).digest('hex').slice(0, n);

/** CloudFormation が名前を生成するときの代わり（SES の名前はどれも [a-zA-Z0-9_-]{1,64} を満たせばよい）。 */
export const generatedName = (id: string) => `cdkpf-${lc(id).slice(0, 20)}-${hexOf(id, 8)}`;

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function list(v: unknown, where: string): any[] {
  if (!Array.isArray(v)) throw new MapperError(`${where}: not a list`);
  return v;
}

/** 文字列。スキーマ上の文字列に整数が書かれていれば、CloudFormation と同じく文字列にする（SmtpReplyCode 550 など）。 */
function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

function num(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not a number: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
}

// ---------------------------------------------------------------- intrinsics

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
  'AWS::StackName': 'cdkpf',
};

const topicArn = (name: string) => `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:${name}`;
const busArn = (name: string) => `arn:aws:events:${REGION}:${EMULATOR_ACCOUNT}:event-bus/${name}`;
const functionArn = (name: string) => `arn:aws:lambda:${REGION}:${EMULATOR_ACCOUNT}:function:${name}`;

/** 書かれた名前（リテラルか、解ける参照）か、生成した名前。 */
function ownName(resources: Record<string, any>, id: string, v: unknown, where: string, seen: Set<string>): string {
  return v === undefined ? generatedName(id) : str(resolveValue(v, resources, where, seen), where);
}

function refValue(resources: Record<string, any>, id: string, attr: string | undefined, seen: Set<string>): string | undefined {
  const r = typeof id === 'string' ? resources[id] : undefined;
  if (r === undefined) return undefined;
  if (seen.has(id)) throw new MapperError(`circular reference through ${id}`);
  const s2 = new Set(seen).add(id);
  const p = isObj(r.Properties) ? r.Properties : {};
  const w = `${id}.Properties`;
  switch (r.Type) {
    case TOPIC: {
      const n = ownName(resources, id, p.TopicName, `${w}.TopicName`, s2);
      if (attr === undefined || attr === 'TopicArn') return topicArn(n);
      return attr === 'TopicName' ? n : undefined;
    }
    case EVENT_BUS: {
      const n = ownName(resources, id, p.Name, `${w}.Name`, s2);
      if (attr === undefined || attr === 'Name') return n;
      return attr === 'Arn' ? busArn(n) : undefined;
    }
    case FUNCTION: {
      const n = ownName(resources, id, p.FunctionName, `${w}.FunctionName`, s2);
      if (attr === undefined) return n;
      return attr === 'Arn' ? functionArn(n) : undefined;
    }
    case ROLE:
      // 代役: 関数はどれも接続ごとに 1 つ作る共有ロールで動く。ARN は形だけ合わせる
      return attr === 'Arn' ? `arn:aws:iam::${EMULATOR_ACCOUNT}:role/${generatedName(id)}` : attr === undefined ? generatedName(id) : undefined;
    default:
  }
  const kind = KIND_OF[r.Type];
  if (kind === undefined || attr !== undefined) return undefined;
  switch (kind) {
    case 'configurationset': return ownName(resources, id, p.Name, `${w}.Name`, s2);
    case 'contactlist': return ownName(resources, id, p.ContactListName, `${w}.ContactListName`, s2);
    case 'template': return ownName(resources, id, isObj(p.Template) ? p.Template.TemplateName : undefined, `${w}.Template.TemplateName`, s2);
    case 'emailidentity': return str(resolveValue(p.EmailIdentity, resources, `${w}.EmailIdentity`, s2), `${w}.EmailIdentity`);
    case 'receiptruleset': return ownName(resources, id, p.RuleSetName, `${w}.RuleSetName`, s2);
    case 'receiptrule': return ownName(resources, id, isObj(p.Rule) ? p.Rule.Name : undefined, `${w}.Rule.Name`, s2);
    default: return undefined;
  }
}

export function resolveValue(v: unknown, resources: Record<string, any>, where: string, seen: Set<string> = new Set()): unknown {
  if (Array.isArray(v)) return v.map((x, i) => resolveValue(x, resources, `${where}[${i}]`, seen));
  if (!isObj(v)) return v;
  const keys = Object.keys(v);
  if (keys.length === 1 && keys[0] === 'Ref') {
    if (typeof v.Ref === 'string' && PSEUDO[v.Ref] !== undefined) return PSEUDO[v.Ref];
    const r = typeof v.Ref === 'string' ? refValue(resources, v.Ref, undefined, seen) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Ref to ${JSON.stringify(v.Ref)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::GetAtt') {
    const ga = v['Fn::GetAtt'];
    const [id, attr] = Array.isArray(ga) ? ga : typeof ga === 'string' ? [ga.split('.')[0], ga.split('.').slice(1).join('.')] : [];
    const r = typeof id === 'string' && typeof attr === 'string' ? refValue(resources, id, attr, seen) : undefined;
    if (r !== undefined) return r;
    throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(ga)} cannot be resolved`);
  }
  if (keys.length === 1 && keys[0] === 'Fn::Sub') {
    if (typeof v['Fn::Sub'] !== 'string') throw new MapperError(`${where}: Fn::Sub with variables is not supported`);
    return v['Fn::Sub'].replace(/\$\{([^}!]*)\}/g, (_m: string, name: string) => {
      if (PSEUDO[name] !== undefined) return PSEUDO[name];
      const i = name.indexOf('.');
      const r = i < 0 ? refValue(resources, name, undefined, seen) : refValue(resources, name.slice(0, i), name.slice(i + 1), seen);
      if (r !== undefined) return r;
      throw new MapperError(`${where}: Fn::Sub variable \${${name}} cannot be resolved`);
    });
  }
  if (keys.length === 1 && keys[0] === 'Fn::Join') {
    const j = v['Fn::Join'];
    if (!Array.isArray(j) || j.length !== 2 || typeof j[0] !== 'string') throw new MapperError(`${where}: malformed Fn::Join`);
    const parts = resolveValue(j[1], resources, `${where}.Fn::Join`, seen);
    if (!Array.isArray(parts)) throw new MapperError(`${where}: Fn::Join of a non-list`);
    return parts.map((p, i) => { if (typeof p !== 'string') throw new MapperError(`${where}.Fn::Join[${i}]: not a string`); return p; }).join(j[0]);
  }
  if (keys.some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic ${keys.join(', ')} is not supported`);
  const out: Record<string, unknown> = {};
  for (const k of keys) out[k] = resolveValue(v[k], resources, `${where}.${k}`, seen);
  return out;
}

// ---------------------------------------------------------------- spec-driven mapper

/** 葉の型か、入れ子のオブジェクト / リスト。`[apiName, spec]` は名前を変えて写す。 */
type Spec = 'str' | 'num' | 'bool' | ((v: unknown, where: string) => unknown) | { readonly o: Fields } | { readonly l: Spec };
type Fields = Readonly<Record<string, Spec | readonly [string, Spec]>>;

export function mapSpec(v: unknown, spec: Spec, where: string): unknown {
  if (spec === 'str') return str(v, where);
  if (spec === 'num') return num(v, where);
  if (spec === 'bool') return bool(v, where);
  if (typeof spec === 'function') return spec(v, where);
  if ('l' in spec) return list(v, where).map((x, i) => mapSpec(x, spec.l, `${where}[${i}]`));
  const o = obj(v, where);
  only(o, Object.keys(spec.o), where);
  const out: Record<string, unknown> = {};
  for (const [k, f] of Object.entries(spec.o)) {
    if (o[k] === undefined) continue;
    const [name, s] = Array.isArray(f) ? f as readonly [string, Spec] : [k, f as Spec];
    out[name] = mapSpec(o[k], s, `${where}.${k}`);
  }
  return out;
}

const TAGS: Spec = { l: { o: { Key: 'str', Value: 'str' } } };

/** v1 の綴り -> v2 の綴り（それ以外は書かれたとおり）。 */
export const EVENT_TYPE_V2: Readonly<Record<string, string>> = {
  send: 'SEND',
  reject: 'REJECT',
  bounce: 'BOUNCE',
  complaint: 'COMPLAINT',
  delivery: 'DELIVERY',
  open: 'OPEN',
  click: 'CLICK',
  renderingFailure: 'RENDERING_FAILURE',
  deliveryDelay: 'DELIVERY_DELAY',
  subscription: 'SUBSCRIPTION',
};
export const DIMENSION_SOURCE_V2: Readonly<Record<string, string>> = { messageTag: 'MESSAGE_TAG', emailHeader: 'EMAIL_HEADER', linkTag: 'LINK_TAG' };
const v1ToV2 = (table: Readonly<Record<string, string>>) => (v: unknown, where: string) => {
  const s = str(v, where);
  return Object.prototype.hasOwnProperty.call(table, s) ? table[s] : s;
};

const CONFIGURATION_SET_FIELDS: Fields = {
  TrackingOptions: { o: { CustomRedirectDomain: 'str', HttpsPolicy: 'str' } },
  DeliveryOptions: { o: { TlsPolicy: 'str', SendingPoolName: 'str', MaxDeliverySeconds: 'num' } },
  ReputationOptions: { o: { ReputationMetricsEnabled: 'bool' } },
  SendingOptions: { o: { SendingEnabled: 'bool' } },
  SuppressionOptions: {
    o: {
      SuppressedReasons: { l: 'str' },
      ValidationOptions: { o: { ConditionThreshold: { o: { ConditionThresholdEnabled: 'str', OverallConfidenceThreshold: { o: { ConfidenceVerdictThreshold: 'str' } } } } } },
    },
  },
  VdmOptions: { o: { DashboardOptions: { o: { EngagementMetrics: 'str' } }, GuardianOptions: { o: { OptimizedSharedDelivery: 'str' } } } },
  ArchivingOptions: { o: { ArchiveArn: 'str' } },
  Tags: TAGS,
};

const EVENT_DESTINATION_FIELDS: Fields = {
  Enabled: 'bool',
  MatchingEventTypes: { l: v1ToV2(EVENT_TYPE_V2) },
  CloudWatchDestination: {
    o: { DimensionConfigurations: { l: { o: { DimensionName: 'str', DimensionValueSource: v1ToV2(DIMENSION_SOURCE_V2), DefaultDimensionValue: 'str' } } } },
  },
  KinesisFirehoseDestination: { o: { IAMRoleARN: ['IamRoleArn', 'str'], DeliveryStreamARN: ['DeliveryStreamArn', 'str'] } },
  SnsDestination: { o: { TopicARN: ['TopicArn', 'str'] } },
  EventBridgeDestination: { o: { EventBusArn: 'str' } },
};

const CONTACT_LIST_FIELDS: Fields = {
  Description: 'str',
  Topics: { l: { o: { TopicName: 'str', DisplayName: 'str', Description: 'str', DefaultSubscriptionStatus: 'str' } } },
  Tags: TAGS,
};

const TOPIC_ARN = { TopicArn: 'str' } as const;
const RECEIPT_RULE_FIELDS: Fields = {
  Enabled: 'bool',
  TlsPolicy: 'str',
  Recipients: { l: 'str' },
  ScanEnabled: 'bool',
  Actions: {
    l: {
      o: {
        AddHeaderAction: { o: { HeaderName: 'str', HeaderValue: 'str' } },
        BounceAction: { o: { Sender: 'str', SmtpReplyCode: 'str', Message: 'str', StatusCode: 'str', ...TOPIC_ARN } },
        ConnectAction: { o: { InstanceARN: 'str', IAMRoleARN: 'str' } },
        LambdaAction: { o: { FunctionArn: 'str', InvocationType: 'str', ...TOPIC_ARN } },
        S3Action: { o: { BucketName: 'str', ObjectKeyPrefix: 'str', IamRoleArn: 'str', KmsKeyArn: 'str', ...TOPIC_ARN } },
        SNSAction: { o: { Encoding: 'str', ...TOPIC_ARN } },
        StopAction: { o: { Scope: 'str', ...TOPIC_ARN } },
        WorkmailAction: { o: { OrganizationArn: 'str', ...TOPIC_ARN } },
      },
    },
  },
};

// ---------------------------------------------------------------- per-kind mappers

export interface EmailIdentityFollowUps {
  readonly dkim?: Record<string, unknown>;
  readonly mailFrom?: Record<string, unknown>;
  readonly feedback?: Record<string, unknown>;
}

type Mapped = { input: Record<string, any>; followUps?: EmailIdentityFollowUps };

function mapKind(kind: Kind, p: Record<string, any>, where: string, logicalId: string): Mapped {
  switch (kind) {
    case 'configurationset': {
      only(p, ['Name', ...Object.keys(CONFIGURATION_SET_FIELDS)], where);
      const { Name, ...rest } = p;
      return { input: { ConfigurationSetName: Name === undefined ? generatedName(logicalId) : str(Name, `${where}.Name`), ...(mapSpec(rest, { o: CONFIGURATION_SET_FIELDS }, where) as object) } };
    }
    case 'eventdestination': {
      only(p, ['ConfigurationSetName', 'EventDestination'], where);
      const ed = obj(p.EventDestination, `${where}.EventDestination`);
      only(ed, ['Name', ...Object.keys(EVENT_DESTINATION_FIELDS)], `${where}.EventDestination`);
      const { Name, ...rest } = ed;
      return {
        input: {
          ConfigurationSetName: str(p.ConfigurationSetName, `${where}.ConfigurationSetName`),
          EventDestinationName: Name === undefined ? generatedName(logicalId) : str(Name, `${where}.EventDestination.Name`),
          EventDestination: mapSpec(rest, { o: EVENT_DESTINATION_FIELDS }, `${where}.EventDestination`),
        },
      };
    }
    case 'emailidentity': {
      only(p, ['EmailIdentity', 'ConfigurationSetAttributes', 'DkimSigningAttributes', 'DkimAttributes', 'MailFromAttributes', 'FeedbackAttributes', 'Tags'], where);
      const input: Record<string, unknown> = { EmailIdentity: str(p.EmailIdentity, `${where}.EmailIdentity`) };
      if (p.ConfigurationSetAttributes !== undefined) {
        const c = mapSpec(p.ConfigurationSetAttributes, { o: { ConfigurationSetName: 'str' } }, `${where}.ConfigurationSetAttributes`) as Record<string, unknown>;
        if (c.ConfigurationSetName !== undefined) input.ConfigurationSetName = c.ConfigurationSetName;
      }
      if (p.DkimSigningAttributes !== undefined) {
        input.DkimSigningAttributes = mapSpec(p.DkimSigningAttributes, { o: { DomainSigningSelector: 'str', DomainSigningPrivateKey: 'str', NextSigningKeyLength: 'str' } }, `${where}.DkimSigningAttributes`);
      }
      if (p.Tags !== undefined) input.Tags = mapSpec(p.Tags, TAGS, `${where}.Tags`);
      const followUps: { dkim?: Record<string, unknown>; mailFrom?: Record<string, unknown>; feedback?: Record<string, unknown> } = {};
      if (p.DkimAttributes !== undefined) followUps.dkim = mapSpec(p.DkimAttributes, { o: { SigningEnabled: 'bool' } }, `${where}.DkimAttributes`) as Record<string, unknown>;
      if (p.MailFromAttributes !== undefined) followUps.mailFrom = mapSpec(p.MailFromAttributes, { o: { MailFromDomain: 'str', BehaviorOnMxFailure: 'str' } }, `${where}.MailFromAttributes`) as Record<string, unknown>;
      if (p.FeedbackAttributes !== undefined) followUps.feedback = mapSpec(p.FeedbackAttributes, { o: { EmailForwardingEnabled: 'bool' } }, `${where}.FeedbackAttributes`) as Record<string, unknown>;
      return { input, followUps };
    }
    case 'template': {
      only(p, ['Template', 'Tags'], where);
      const t = p.Template === undefined ? {} : obj(p.Template, `${where}.Template`);
      only(t, ['TemplateName', 'SubjectPart', 'TextPart', 'HtmlPart'], `${where}.Template`);
      const content: Record<string, unknown> = {};
      if (t.SubjectPart !== undefined) content.Subject = str(t.SubjectPart, `${where}.Template.SubjectPart`);
      if (t.TextPart !== undefined) content.Text = str(t.TextPart, `${where}.Template.TextPart`);
      if (t.HtmlPart !== undefined) content.Html = str(t.HtmlPart, `${where}.Template.HtmlPart`);
      const input: Record<string, unknown> = {
        TemplateName: t.TemplateName === undefined ? generatedName(logicalId) : str(t.TemplateName, `${where}.Template.TemplateName`),
        TemplateContent: content,
      };
      if (p.Tags !== undefined) input.Tags = mapSpec(p.Tags, TAGS, `${where}.Tags`);
      return { input };
    }
    case 'contactlist': {
      only(p, ['ContactListName', ...Object.keys(CONTACT_LIST_FIELDS)], where);
      const { ContactListName, ...rest } = p;
      return { input: { ContactListName: ContactListName === undefined ? generatedName(logicalId) : str(ContactListName, `${where}.ContactListName`), ...(mapSpec(rest, { o: CONTACT_LIST_FIELDS }, where) as object) } };
    }
    case 'receiptruleset': {
      only(p, ['RuleSetName'], where);
      return { input: { RuleSetName: p.RuleSetName === undefined ? generatedName(logicalId) : str(p.RuleSetName, `${where}.RuleSetName`) } };
    }
    case 'receiptrule': {
      only(p, ['RuleSetName', 'After', 'Rule'], where);
      const r = obj(p.Rule, `${where}.Rule`);
      only(r, ['Name', ...Object.keys(RECEIPT_RULE_FIELDS)], `${where}.Rule`);
      const { Name, ...rest } = r;
      const input: Record<string, unknown> = {
        RuleSetName: str(p.RuleSetName, `${where}.RuleSetName`),
        Rule: { Name: Name === undefined ? generatedName(logicalId) : str(Name, `${where}.Rule.Name`), ...(mapSpec(rest, { o: RECEIPT_RULE_FIELDS }, `${where}.Rule`) as object) },
      };
      if (p.After !== undefined) input.After = str(p.After, `${where}.After`);
      return { input };
    }
    case 'receiptfilter': {
      only(p, ['Filter'], where);
      const f = obj(p.Filter, `${where}.Filter`);
      only(f, ['Name', 'IpFilter'], `${where}.Filter`);
      const filter: Record<string, unknown> = { Name: f.Name === undefined ? generatedName(logicalId) : str(f.Name, `${where}.Filter.Name`) };
      if (f.IpFilter !== undefined) filter.IpFilter = mapSpec(f.IpFilter, { o: { Policy: 'str', Cidr: 'str' } }, `${where}.Filter.IpFilter`);
      return { input: { Filter: filter } };
    }
    default:
      throw new MapperError(`${logicalId}: kind ${kind as string} is not mapped`);
  }
}

// ---------------------------------------------------------------- prerequisites

export interface TopicCall { readonly logicalId: string; readonly name: string; readonly attributes: Record<string, string> }
export interface TopicPolicyCall { readonly logicalId: string; readonly topicArns: string[]; readonly policy: string }
export interface BusCall { readonly logicalId: string; readonly name: string }

function mapTopic(resources: Record<string, any>, id: string): TopicCall {
  const where = `${id}.Properties`;
  const p = resolveValue(resources[id].Properties ?? {}, resources, where) as Record<string, any>;
  only(obj(p, where), ['TopicName', 'KmsMasterKeyId', 'DisplayName'], where);
  const attributes: Record<string, string> = {};
  if (p.KmsMasterKeyId !== undefined) attributes.KmsMasterKeyId = str(p.KmsMasterKeyId, `${where}.KmsMasterKeyId`);
  if (p.DisplayName !== undefined) attributes.DisplayName = str(p.DisplayName, `${where}.DisplayName`);
  return { logicalId: id, name: p.TopicName === undefined ? generatedName(id) : str(p.TopicName, `${where}.TopicName`), attributes };
}

function mapTopicPolicy(resources: Record<string, any>, id: string): TopicPolicyCall {
  const where = `${id}.Properties`;
  const p = obj(resolveValue(resources[id].Properties ?? {}, resources, where), where);
  only(p, ['Topics', 'PolicyDocument'], where);
  const doc = p.PolicyDocument;
  return {
    logicalId: id,
    topicArns: list(p.Topics, `${where}.Topics`).map((t, i) => str(t, `${where}.Topics[${i}]`)),
    policy: typeof doc === 'string' ? doc : JSON.stringify(obj(doc, `${where}.PolicyDocument`)),
  };
}

function mapBus(resources: Record<string, any>, id: string): BusCall {
  const where = `${id}.Properties`;
  const p = obj(resolveValue(resources[id].Properties ?? {}, resources, where), where);
  only(p, ['Name'], where);
  return { logicalId: id, name: p.Name === undefined ? generatedName(id) : str(p.Name, `${where}.Name`) };
}

export interface FunctionCall { readonly logicalId: string; readonly name: string }
export interface PermissionCall { readonly logicalId: string; readonly input: Record<string, string> }

/**
 * Lambda 関数は前提リソースとしてエミュレータに作る（エミュレータの CreateReceiptRule は関数の有無を確かめる。1.0.1111 で実測）。
 * コードと実行ロールは代役（1 ファイルの python 関数と、接続ごとに 1 つの共有ロール）で、テンプレートが書いた名前だけを写す。
 */
function mapFunction(resources: Record<string, any>, id: string): FunctionCall {
  const where = `${id}.Properties`;
  const p = obj(resources[id].Properties ?? {}, where);
  return { logicalId: id, name: ownName(resources, id, p.FunctionName, `${where}.FunctionName`, new Set()) };
}

function mapPermission(resources: Record<string, any>, id: string): PermissionCall {
  const where = `${id}.Properties`;
  const p = obj(resolveValue(resources[id].Properties ?? {}, resources, where), where);
  only(p, ['FunctionName', 'Action', 'Principal', 'SourceAccount', 'SourceArn'], where);
  const input: Record<string, string> = {};
  for (const k of Object.keys(p)) input[k] = str(p[k], `${where}.${k}`);
  return { logicalId: id, input };
}

// ---------------------------------------------------------------- template -> API input

export interface ResourceCall {
  readonly logicalId: string;
  readonly kind: Kind;
  readonly input: Record<string, any>;
  readonly followUps?: EmailIdentityFollowUps;
  /** 先に作るもの（参照と DependsOn）。 */
  readonly deps: string[];
}

export interface SesApiInput {
  readonly functions: FunctionCall[];
  readonly permissions: PermissionCall[];
  readonly topics: TopicCall[];
  readonly topicPolicies: TopicPolicyCall[];
  readonly buses: BusCall[];
  /** 作る順。 */
  readonly calls: ResourceCall[];
}

/** Properties の中の Ref / GetAtt / Fn::Sub が指す論理 ID。 */
function refsIn(v: unknown, out: Set<string> = new Set()): Set<string> {
  if (Array.isArray(v)) {
    v.forEach((x) => refsIn(x, out));
  } else if (isObj(v)) {
    for (const [k, x] of Object.entries(v)) {
      if (k === 'Ref' && typeof x === 'string') out.add(x);
      else if (k === 'Fn::GetAtt') out.add(Array.isArray(x) ? String(x[0]) : String(x).split('.')[0]);
      else if (k === 'Fn::Sub' && typeof x === 'string') for (const m of x.matchAll(/\$\{([^}.!]+)/g)) out.add(m[1]);
      else refsIn(x, out);
    }
  }
  return out;
}

export function mapResource(type: string, props: unknown, logicalId: string, resources: Record<string, any> = {}): ResourceCall {
  const kind = KIND_OF[type];
  if (kind === undefined) throw new MapperError(`${logicalId}: resource type ${type} is not mapped`);
  const where = `${logicalId}.Properties`;
  const p0 = props === undefined ? {} : obj(props, where);
  const p = resolveValue(p0, resources, where) as Record<string, any>;
  const { input, followUps } = mapKind(kind, p, where, logicalId);
  const deps = [...refsIn(p0)].filter((d) => KIND_OF[resources[d]?.Type] !== undefined);
  return { logicalId, kind, input, ...(followUps ? { followUps } : {}), deps };
}

const TOP_FIELDS = ['Type', 'Properties', 'DependsOn', 'Metadata', 'DeletionPolicy', 'UpdateReplacePolicy'];

export function toApiInput(template: any): SesApiInput {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  for (const k of Object.keys(template)) {
    if (!['AWSTemplateFormatVersion', 'Description', 'Resources', 'Outputs', 'Metadata'].includes(k)) throw new MapperError(`unhandled fields in template: ${k}`);
  }
  const resources: Record<string, any> = template.Resources;
  const out: {
    functions: FunctionCall[];
    permissions: PermissionCall[];
    topics: TopicCall[];
    topicPolicies: TopicPolicyCall[];
    buses: BusCall[];
    calls: ResourceCall[];
  } = { functions: [], permissions: [], topics: [], topicPolicies: [], buses: [], calls: [] };
  for (const id of Object.keys(resources).sort()) {
    const r = resources[id];
    if (!isObj(r)) throw new MapperError(`${id}: not an object`);
    const unknown = Object.keys(r).filter((k) => !TOP_FIELDS.includes(k));
    if (unknown.length) throw new MapperError(`unhandled fields in ${id}: ${unknown.sort().join(', ')}`);
    const type = String(r.Type);
    if (type === TOPIC) { out.topics.push(mapTopic(resources, id)); continue; }
    if (type === TOPIC_POLICY) { out.topicPolicies.push(mapTopicPolicy(resources, id)); continue; }
    if (type === EVENT_BUS) { out.buses.push(mapBus(resources, id)); continue; }
    if (type === FUNCTION) { out.functions.push(mapFunction(resources, id)); continue; }
    if (type === PERMISSION) { out.permissions.push(mapPermission(resources, id)); continue; }
    if (type === ROLE) continue;
    const c = mapResource(type, r.Properties, id, resources);
    const dependsOn = r.DependsOn === undefined ? [] : Array.isArray(r.DependsOn) ? r.DependsOn : [r.DependsOn];
    const deps = [...new Set([...c.deps, ...dependsOn.filter((d: unknown) => typeof d === 'string' && KIND_OF[resources[d]?.Type] !== undefined)])];
    out.calls.push({ ...c, deps });
  }
  if (!out.calls.length) throw new MapperError('no AWS::SES resource');
  return { ...out, calls: topoSort(out.calls) };
}

function topoSort(calls: ResourceCall[]): ResourceCall[] {
  const byId = new Map(calls.map((c) => [c.logicalId, c]));
  const res: ResourceCall[] = [];
  const done = new Set<string>();
  const pending = [...calls].sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind) || a.logicalId.localeCompare(b.logicalId));
  while (pending.length) {
    const i = pending.findIndex((c) => c.deps.every((d) => done.has(d) || !byId.has(d)));
    if (i < 0) throw new MapperError(`circular references among ${pending.map((c) => c.logicalId).join(', ')}`);
    const [c] = pending.splice(i, 1);
    res.push(c);
    done.add(c.logicalId);
  }
  return res;
}

// ---------------------------------------------------------------- emulator call

interface Clients {
  readonly v2: SESv2Client;
  readonly v1: SESClient;
  readonly sns: SNSClient;
  readonly events: EventBridgeClient;
  readonly iam: IAMClient;
  readonly lambda: LambdaClient;
}
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    const v2 = new SESv2Client(clientConfig(conn));
    const v1 = new SESClient(clientConfig(conn));
    const sns = new SNSClient(clientConfig(conn));
    const events = new EventBridgeClient(clientConfig(conn));
    const iam = new IAMClient(clientConfig(conn));
    const lambda = new LambdaClient(clientConfig(conn));
    for (const x of [v2, v1, sns, events, iam, lambda]) localOnly(x, host);
    c = { v2, v1, sns, events, iam, lambda };
    clientCache.set(conn, c);
  }
  return c;
}

const roleCache = new WeakMap<EmulatorConnection, Promise<string>>();
/** 関数の共有実行ロール（接続ごとに 1 つ）。 */
function lambdaRole(conn: EmulatorConnection, c: Clients): Promise<string> {
  let p = roleCache.get(conn);
  if (!p) {
    p = c.iam.send(new CreateRoleCommand({
      RoleName: `cdkpf-ses-fn-${hexOf(String(Date.now()), 8)}`,
      AssumeRolePolicyDocument: JSON.stringify({
        Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }],
      }),
    })).then((r) => String(r.Role?.Arn));
    roleCache.set(conn, p);
  }
  return p;
}

/** 前の呼び出しの取りこぼしを含め、エミュレータの SES の資源を全部消す。 */
async function wipe(c: Clients): Promise<void> {
  const all = async <T>(page: (token?: string) => Promise<{ items: T[]; next?: string }>): Promise<T[]> => {
    const out: T[] = [];
    let token: string | undefined;
    do {
      const r = await page(token);
      out.push(...r.items);
      token = r.next;
    } while (token);
    return out;
  };
  const sets = await all(async (NextToken) => {
    const r = await c.v2.send(new ListConfigurationSetsCommand({ NextToken }));
    return { items: r.ConfigurationSets ?? [], next: r.NextToken };
  });
  for (const n of sets) await c.v2.send(new DeleteConfigurationSetCommand({ ConfigurationSetName: n })).catch(() => undefined);
  const ids = await all(async (NextToken) => {
    const r = await c.v2.send(new ListEmailIdentitiesCommand({ NextToken }));
    return { items: (r.EmailIdentities ?? []).map((x) => String(x.IdentityName)), next: r.NextToken };
  });
  for (const n of ids) await c.v2.send(new DeleteEmailIdentityCommand({ EmailIdentity: n })).catch(() => undefined);
  const templates = await all(async (NextToken) => {
    const r = await c.v2.send(new ListEmailTemplatesCommand({ NextToken }));
    return { items: (r.TemplatesMetadata ?? []).map((x) => String(x.TemplateName)), next: r.NextToken };
  });
  for (const n of templates) await c.v2.send(new DeleteEmailTemplateCommand({ TemplateName: n })).catch(() => undefined);
  const lists = await all(async (NextToken) => {
    const r = await c.v2.send(new ListContactListsCommand({ NextToken }));
    return { items: (r.ContactLists ?? []).map((x) => String(x.ContactListName)), next: r.NextToken };
  });
  for (const n of lists) await c.v2.send(new DeleteContactListCommand({ ContactListName: n })).catch(() => undefined);
  await c.v1.send(new SetActiveReceiptRuleSetCommand({})).catch(() => undefined);
  const ruleSets = await all(async (NextToken) => {
    const r = await c.v1.send(new ListReceiptRuleSetsCommand({ NextToken }));
    return { items: (r.RuleSets ?? []).map((x) => String(x.Name)), next: r.NextToken };
  });
  for (const n of ruleSets) await c.v1.send(new DeleteReceiptRuleSetCommand({ RuleSetName: n })).catch(() => undefined);
  const filters = (await c.v1.send(new ListReceiptFiltersCommand({}))).Filters ?? [];
  for (const f of filters) await c.v1.send(new DeleteReceiptFilterCommand({ FilterName: f.Name })).catch(() => undefined);
}

/** 順序を持たない一覧（スキーマの insertionOrder: false）を並べてから比べる。 */
export function sortSets<T>(v: T): T {
  const w: any = clone(v);
  if (Array.isArray(w?.MatchingEventTypes)) w.MatchingEventTypes = [...w.MatchingEventTypes].sort();
  const so = w?.SuppressionOptions;
  if (Array.isArray(so?.SuppressedReasons)) so.SuppressedReasons = [...so.SuppressedReasons].sort();
  return w;
}

const sortTags = (l: unknown) => JSON.stringify((Array.isArray(l) ? l : []).map((x: any) => [x.Key, x.Value]).sort());

/** 往復比較の形（送ったもの、Get の答え）。Tags は順序を問わず別に比べる。 */
export function roundTripView(kind: Kind, sent: Record<string, any>, followUps?: EmailIdentityFollowUps): Record<string, any> {
  const s = clone(sent);
  delete s.Tags;
  switch (kind) {
    case 'eventdestination': return sortSets({ Name: s.EventDestinationName, ...s.EventDestination });
    case 'template': return { TemplateName: s.TemplateName, TemplateContent: s.TemplateContent };
    case 'receiptrule': return { Rule: s.Rule };
    case 'receiptfilter': return s.Filter;
    case 'emailidentity': {
      const v: Record<string, any> = {};
      if (s.ConfigurationSetName !== undefined) v.ConfigurationSetName = s.ConfigurationSetName;
      if (followUps?.dkim?.SigningEnabled !== undefined) v.DkimAttributes = { SigningEnabled: followUps.dkim.SigningEnabled };
      if (followUps?.mailFrom !== undefined) v.MailFromAttributes = clone(followUps.mailFrom);
      if (followUps?.feedback?.EmailForwardingEnabled !== undefined) v.FeedbackForwardingStatus = followUps.feedback.EmailForwardingEnabled;
      return v;
    }
    case 'configurationset': return sortSets(s);
    default: return s;
  }
}

async function readBack(c: Clients, kind: Kind, sent: Record<string, any>): Promise<{ got: any; tags?: unknown }> {
  switch (kind) {
    case 'configurationset': {
      const g = await c.v2.send(new GetConfigurationSetCommand({ ConfigurationSetName: sent.ConfigurationSetName }));
      return { got: sortSets(g), tags: g.Tags };
    }
    case 'eventdestination': {
      const g = await c.v2.send(new GetConfigurationSetEventDestinationsCommand({ ConfigurationSetName: sent.ConfigurationSetName }));
      return { got: sortSets((g.EventDestinations ?? []).find((d) => d.Name === sent.EventDestinationName) ?? {}) };
    }
    case 'emailidentity': {
      const g = await c.v2.send(new GetEmailIdentityCommand({ EmailIdentity: sent.EmailIdentity }));
      return { got: g, tags: g.Tags };
    }
    case 'template': {
      const g = await c.v2.send(new GetEmailTemplateCommand({ TemplateName: sent.TemplateName }));
      return { got: g, tags: g.Tags };
    }
    case 'contactlist': {
      const g = await c.v2.send(new GetContactListCommand({ ContactListName: sent.ContactListName }));
      return { got: g, tags: g.Tags };
    }
    case 'receiptruleset': {
      const g = await c.v1.send(new DescribeReceiptRuleSetCommand({ RuleSetName: sent.RuleSetName }));
      return { got: { RuleSetName: g.Metadata?.Name } };
    }
    case 'receiptrule': {
      const g = await c.v1.send(new DescribeReceiptRuleCommand({ RuleSetName: sent.RuleSetName, RuleName: sent.Rule.Name }));
      return { got: { Rule: g.Rule } };
    }
    case 'receiptfilter': {
      const g = await c.v1.send(new ListReceiptFiltersCommand({}));
      return { got: (g.Filters ?? []).find((f) => f.Name === sent.Filter.Name) ?? {} };
    }
    default: return { got: {} };
  }
}

async function create(c: Clients, r: ResourceCall): Promise<void> {
  const i = r.input as any;
  switch (r.kind) {
    case 'configurationset': await c.v2.send(new CreateConfigurationSetCommand(i)); return;
    case 'eventdestination': await c.v2.send(new CreateConfigurationSetEventDestinationCommand(i)); return;
    case 'template': await c.v2.send(new CreateEmailTemplateCommand(i)); return;
    case 'contactlist': await c.v2.send(new CreateContactListCommand(i)); return;
    case 'receiptruleset': await c.v1.send(new CreateReceiptRuleSetCommand(i)); return;
    case 'receiptrule': await c.v1.send(new CreateReceiptRuleCommand(i)); return;
    case 'receiptfilter': await c.v1.send(new CreateReceiptFilterCommand(i)); return;
    case 'emailidentity': {
      await c.v2.send(new CreateEmailIdentityCommand(i));
      const f = r.followUps ?? {};
      if (f.dkim) await c.v2.send(new PutEmailIdentityDkimAttributesCommand({ EmailIdentity: i.EmailIdentity, ...f.dkim } as any));
      if (f.mailFrom) await c.v2.send(new PutEmailIdentityMailFromAttributesCommand({ EmailIdentity: i.EmailIdentity, ...f.mailFrom } as any));
      if (f.feedback) await c.v2.send(new PutEmailIdentityFeedbackAttributesCommand({ EmailIdentity: i.EmailIdentity, ...f.feedback } as any));
      return;
    }
    default:
  }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let input: SesApiInput;
  try {
    input = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = clients(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const reject = (e: any, stage: string): EmulatorOutcome => {
    const se = serviceError(e);
    if (!se) return fail(stage, e);
    if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
    if (/this emulator holds at most/.test(se.message)) return { outcome: 'inconclusive', stage: 'emulator-cap', errorCode: se.code, errorMessage: se.message };
    return { outcome: 'rejected', errorCode: se.code, errorMessage: se.message };
  };
  try {
    await wipe(c);
  } catch (e) {
    return fail('wipe', e);
  }
  const topics: string[] = [];
  const buses: string[] = [];
  const functions: string[] = [];
  try {
    for (const f of input.functions) {
      try {
        await c.lambda.send(new DeleteFunctionCommand({ FunctionName: f.name })).catch(() => undefined);
        await c.lambda.send(new CreateFunctionCommand({
          FunctionName: f.name,
          Runtime: 'python3.12',
          Handler: 'index.handler',
          Role: await lambdaRole(conn, c),
          Code: { ZipFile: zipOne('index.py', 'def handler(e, c):\n  return 0\n') },
        }));
        functions.push(f.name);
      } catch (e) {
        return fail(`function ${f.logicalId}`, e);
      }
    }
    for (const [i, p] of input.permissions.entries()) {
      try {
        await c.lambda.send(new AddPermissionCommand({ StatementId: `s${i}`, ...p.input } as any));
      } catch (e) {
        return fail(`permission ${p.logicalId}`, e);
      }
    }
    for (const t of input.topics) {
      try {
        const r = await c.sns.send(new CreateTopicCommand({ Name: t.name, Attributes: t.attributes }));
        topics.push(String(r.TopicArn));
      } catch (e) {
        return fail(`topic ${t.logicalId}`, e);
      }
    }
    for (const b of input.buses) {
      try {
        await c.events.send(new CreateEventBusCommand({ Name: b.name }));
        buses.push(b.name);
      } catch (e) {
        return fail(`bus ${b.logicalId}`, e);
      }
    }
    for (const p of input.topicPolicies) {
      for (const arn of p.topicArns) {
        try {
          await c.sns.send(new SetTopicAttributesCommand({ TopicArn: arn, AttributeName: 'Policy', AttributeValue: p.policy }));
        } catch (e) {
          return fail(`topic policy ${p.logicalId}`, e);
        }
      }
    }
    for (const r of input.calls) {
      try {
        await create(c, r);
      } catch (e) {
        return reject(e, `create ${r.kind} ${r.logicalId}`);
      }
    }
    const mismatches: string[] = [];
    for (const r of input.calls) {
      let back: { got: any; tags?: unknown };
      try {
        back = await readBack(c, r.kind, r.input);
      } catch (e) {
        return fail(`get ${r.logicalId}`, e);
      }
      const { $metadata: _m, ...got } = back.got ?? {};
      mismatches.push(...subsetMismatches(canonicalJson(roundTripView(r.kind, r.input, r.followUps)), canonicalJson(got), `${r.logicalId}.`));
      if (Array.isArray(r.input.Tags) && sortTags(r.input.Tags) !== sortTags(back.tags)) {
        mismatches.push(`${r.logicalId}.Tags: submitted ${sortTags(r.input.Tags)} != returned ${sortTags(back.tags)}`);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    await wipe(c).catch(() => undefined);
    for (const arn of topics) await c.sns.send(new DeleteTopicCommand({ TopicArn: arn })).catch(() => undefined);
    for (const n of buses) await c.events.send(new DeleteEventBusCommand({ Name: n })).catch(() => undefined);
    for (const n of functions) await c.lambda.send(new DeleteFunctionCommand({ FunctionName: n })).catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

/** 変異の対象にする SES リソース（pass と fail で違うものを先に、残りは論理 ID 順）。 */
export function targetsOf(pass: any, fail?: any): string[] {
  const rs: Record<string, any> = pass?.Resources ?? {};
  const fs: Record<string, any> = fail?.Resources ?? {};
  const ids = Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined);
  const differs = (x: string) => JSON.stringify(rs[x]) !== JSON.stringify(fs[x]);
  return [...ids.filter(differs), ...ids.filter((x) => !differs(x))];
}

const propsAt = (template: any, id: string): Record<string, any> => {
  const p = template?.Resources?.[id]?.Properties;
  return isObj(p) ? p : {};
};

function withProps(template: any, id: string, props: Record<string, any>): any {
  const t = clone(template);
  t.Resources[id].Properties = clone(props);
  return t;
}

// ---------------------------------------------------------------- mutants

type P = Record<string, any>;
type Path = (string | number)[];
type Gen = Iterable<readonly [string, P]>;

const intrinsic = (v: unknown): boolean => isObj(v) && Object.keys(v).some((k) => k === 'Ref' || k.startsWith('Fn::'));

function leaves(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 8 || intrinsic(v)) return [];
  if (Array.isArray(v)) return v.flatMap((x, i) => leaves(x, [...at, i], depth + 1));
  if (isObj(v)) return Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k], depth + 1));
  return [[at, v]];
}

function nodes(v: unknown, at: Path = [], depth = 0): [Path, unknown][] {
  if (depth > 8) return [];
  const here: [Path, unknown][] = at.length ? [[at, v]] : [];
  if (intrinsic(v)) return here;
  if (Array.isArray(v)) return [...here, ...v.flatMap((x, i) => nodes(x, [...at, i], depth + 1))];
  if (isObj(v)) return [...here, ...Object.entries(v).flatMap(([k, x]) => nodes(x, [...at, k], depth + 1))];
  return here;
}

const getAt = (v: any, at: Path): any => at.reduce((o, k) => (o === undefined || o === null ? undefined : o[k]), v);

function setAt(base: P, at: Path, value: unknown): P {
  const w = clone(base);
  let o: any = w;
  for (let i = 0; i < at.length - 1; i++) {
    if (o[at[i]] === undefined || o[at[i]] === null) o[at[i]] = typeof at[i + 1] === 'number' ? [] : {};
    o = o[at[i]];
  }
  o[at[at.length - 1]] = clone(value);
  return w;
}

function deleteAt(base: P, at: Path): P {
  const w = clone(base);
  const parent = getAt(w, at.slice(0, -1));
  const k = at[at.length - 1];
  if (Array.isArray(parent) && typeof k === 'number') parent.splice(k, 1);
  else if (isObj(parent)) delete parent[k as string];
  return w;
}

/** 名前の境界（[a-zA-Z0-9_-]{1,64}、受信規則は . も、先頭と末尾は英数字）。 */
const NAMES64 = ['a', 'A1', 'a_b', 'a-b', 'a.b', '-a', 'a-', '_a', 'a_', '.a', 'a b', 'a/b', 'é', 'a'.repeat(64), 'a'.repeat(65), ''];
const PEM = '-----BEGIN RSA PRIVATE KEY-----\nQUJD\n-----END RSA PRIVATE KEY-----';
const ARN_TOPIC_HERE = `arn:aws:sns:${REGION}:${EMULATOR_ACCOUNT}:cdkpf-ses-t`;
const ARN_TOPIC_ELSEWHERE = `arn:aws:sns:eu-west-1:${EMULATOR_ACCOUNT}:cdkpf-ses-t`;
const ARN_STREAM_HERE = `arn:aws:firehose:${REGION}:${EMULATOR_ACCOUNT}:deliverystream/cdkpf-ses-s`;
const ARN_STREAM_ELSEWHERE = `arn:aws:firehose:eu-west-1:${EMULATOR_ACCOUNT}:deliverystream/cdkpf-ses-s`;
const ARN_ROLE = `arn:aws:iam::${EMULATOR_ACCOUNT}:role/cdkpf-ses-r`;
const BUS_DEFAULT = busArn('default');

/** 文字列の項目ごとの代表値（書式・名前・ARN）。 */
export const STRINGS: Readonly<Record<string, string[]>> = {
  Name: NAMES64,
  RuleSetName: NAMES64,
  TemplateName: NAMES64,
  ContactListName: NAMES64,
  TopicName: NAMES64,
  DimensionName: ['d', 'a:b', 'a b', 'a'.repeat(256), 'a'.repeat(257), ''],
  DefaultDimensionValue: ['v', 'a b', 'a.b', 'a'.repeat(256), 'a'.repeat(257), ''],
  DisplayName: ['d', 'a'.repeat(128), 'a'.repeat(129), ''],
  Description: ['d', 'a'.repeat(500), 'a'.repeat(501), ''],
  DomainSigningSelector: ['sel', '-sel', 'sel-', 's-el', 's.el', 's_el', 'a'.repeat(63), 'a'.repeat(64), ''],
  DomainSigningPrivateKey: ['QUJD', 'QUJDRA==', 'QUJD\nRA==', 'QUJD RA==', PEM, 'not base64!', ''],
  EmailIdentity: ['example.com', 'sub.example.com', 'a@example.com', 'example', 'a b.com', '-a.example.com', 'EXAMPLE.COM', ''],
  MailFromDomain: ['mail.example.com', 'example.com', 'unrelated.example.org', 'a b.example.com', ''],
  HeaderName: ['X-A', 'x-a', 'X A', 'X:A', 'a'.repeat(50), 'a'.repeat(51), ''],
  HeaderValue: ['v', 'a\nb', 'a'.repeat(2048), 'a'.repeat(2049), ''],
  Sender: ['a@example.com', 'bad', ''],
  SmtpReplyCode: ['550', '421', '450', '504', '599', '99', '250', '400', '600', '5500', 'abc', ''],
  StatusCode: ['5.1.1', '4.7.1', '5.7.26', '5.1', '5.10.1', '5.1.10', '9.9', '2.0.0', '5.1.1.1', ''],
  Message: ['m', ''],
  Cidr: ['10.0.0.0/8', '10.0.0.1', '10.0.0.0/33', '10.0.0.1/8', '::/0', '2001:db8::/32', 'bad', ''],
  EventBusArn: [BUS_DEFAULT, busArn('custom'), 'arn:aws:events:eu-west-1:000000000000:event-bus/default', 'arn:aws:events:us-east-1:111111111111:event-bus/default', 'bad'],
  TopicARN: [ARN_TOPIC_HERE, ARN_TOPIC_ELSEWHERE, ARN_STREAM_HERE, 'bad'],
  TopicArn: [ARN_TOPIC_HERE, ARN_TOPIC_ELSEWHERE, 'bad'],
  DeliveryStreamARN: [ARN_STREAM_HERE, ARN_STREAM_ELSEWHERE, ARN_TOPIC_HERE, 'bad'],
  IAMRoleARN: [ARN_ROLE, 'bad'],
  CustomRedirectDomain: ['track.example.com', 'example', ''],
  Recipients: ['example.com', 'a@example.com', '.example.com', 'a b', ''],
};

/** 列挙の兄弟と大文字小文字違い。 */
export const ENUMS: Readonly<Record<string, string[]>> = {
  MatchingEventTypes: ['SEND', 'send', 'Send', 'RENDERING_FAILURE', 'renderingFailure', 'rendering_failure', 'DELIVERY_DELAY', 'SUBSCRIPTION', 'BOGUS', ''],
  DefaultSubscriptionStatus: ['OPT_IN', 'OPT_OUT', 'OPTIN', 'opt_in', ''],
  TlsPolicy: ['Require', 'Optional', 'REQUIRE', 'OPTIONAL', 'require', ''],
  HttpsPolicy: ['REQUIRE', 'REQUIRE_OPEN_ONLY', 'OPTIONAL', 'require', ''],
  NextSigningKeyLength: ['RSA_1024_BIT', 'RSA_2048_BIT', 'RSA_4096_BIT', 'rsa_2048_bit', ''],
  BehaviorOnMxFailure: ['USE_DEFAULT_VALUE', 'REJECT_MESSAGE', 'use_default_value', ''],
  DimensionValueSource: ['messageTag', 'emailHeader', 'linkTag', 'MESSAGE_TAG', 'LINK_TAG', 'bogus', ''],
  InvocationType: ['Event', 'RequestResponse', 'event', ''],
  Encoding: ['UTF-8', 'Base64', 'utf-8', ''],
  Scope: ['RuleSet', 'ruleset', ''],
  Policy: ['Block', 'Allow', 'block', ''],
  EngagementMetrics: ['ENABLED', 'DISABLED', 'enabled', ''],
  OptimizedSharedDelivery: ['ENABLED', 'DISABLED', 'enabled', ''],
  SuppressedReasons: ['BOUNCE', 'COMPLAINT', 'bounce', ''],
  ConditionThresholdEnabled: ['ENABLED', 'DISABLED', 'enabled'],
  ConfidenceVerdictThreshold: ['MEDIUM', 'HIGH', 'MANAGED', 'LOW'],
};

const BOUNDS: Record<string, number[]> = { MaxDeliverySeconds: [299, 300, 50400, 50401, 0] };

function* gValues(base: P): Gen {
  for (const [at, v] of leaves(base)) {
    const key = [...at].reverse().find((k) => typeof k === 'string') as string | undefined;
    if (key === undefined) continue;
    if (typeof v === 'number') for (const n of new Set([v - 1, v + 1, 0, -1, ...(BOUNDS[key] ?? [])])) if (n !== v) yield ['number', setAt(base, at, n)];
    if (typeof v === 'boolean') yield ['boolean', setAt(base, at, !v)];
    const enums = ENUMS[key];
    if (enums) for (const e of enums) if (e !== v) yield ['enum', setAt(base, at, e)];
    const strs = STRINGS[key];
    if (strs) for (const e of strs) if (e !== v) yield ['string', setAt(base, at, e)];
    if (typeof v === 'string' && v !== '' && !enums && !strs) yield ['empty-string', setAt(base, at, '')];
  }
}

const addHeader = (i: number) => ({ AddHeaderAction: { HeaderName: `X-PF-${i}`, HeaderValue: 'v' } });
const bounce = (code: string, status?: string) => ({ BounceAction: { Sender: 'a@example.com', SmtpReplyCode: code, Message: 'm', ...(status ? { StatusCode: status } : {}) } });

/** 項目を足す（書かれていない側）。種類ごと。 */
const ADDS: Readonly<Record<Kind, [Path, unknown[]][]>> = {
  configurationset: [
    [['DeliveryOptions'], [{ TlsPolicy: 'REQUIRE' }, { MaxDeliverySeconds: 300 }, { MaxDeliverySeconds: 299 }, { MaxDeliverySeconds: 50401 }, { SendingPoolName: 'cdkpf-no-such-pool' }]],
    [['TrackingOptions'], [{ CustomRedirectDomain: 'track.example.com' }, { CustomRedirectDomain: 'track.example.com', HttpsPolicy: 'REQUIRE' }, { HttpsPolicy: 'REQUIRE' }]],
    [['SuppressionOptions'], [{ SuppressedReasons: [] }, { SuppressedReasons: ['BOUNCE', 'COMPLAINT'] }, { SuppressedReasons: ['BOUNCE', 'BOUNCE'] }, { SuppressedReasons: ['bounce'] }]],
    [['VdmOptions'], [{ DashboardOptions: { EngagementMetrics: 'ENABLED' } }, { GuardianOptions: { OptimizedSharedDelivery: 'ENABLED' } }, {}]],
    [['ReputationOptions'], [{ ReputationMetricsEnabled: true }, {}]],
    [['SendingOptions'], [{ SendingEnabled: false }]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }], [{ Key: 'aws:k', Value: 'v' }], [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }]]],
  ],
  contactlist: [
    [['Description'], ['d', 'a'.repeat(501)]],
    [['Topics'], [
      [], [{ TopicName: 't', DisplayName: 'd', DefaultSubscriptionStatus: 'OPT_IN' }, { TopicName: 't', DisplayName: 'e', DefaultSubscriptionStatus: 'OPT_OUT' }],
      Array.from({ length: 20 }, (_, i) => ({ TopicName: `t${i}`, DisplayName: 'd', DefaultSubscriptionStatus: 'OPT_IN' })),
      Array.from({ length: 21 }, (_, i) => ({ TopicName: `t${i}`, DisplayName: 'd', DefaultSubscriptionStatus: 'OPT_IN' })),
    ]],
    [['Tags'], [[{ Key: 'k', Value: 'v' }]]],
  ],
  template: [
    [['Template', 'HtmlPart'], ['<p>h</p>', '']],
    [['Template', 'TextPart'], ['t', '']],
    [['Template', 'SubjectPart'], ['s', '']],
    [['Tags'], [[{ Key: 'k', Value: 'v' }]]],
  ],
  emailidentity: [
    [['DkimSigningAttributes'], [
      { NextSigningKeyLength: 'RSA_2048_BIT' }, { DomainSigningSelector: 'sel' }, { DomainSigningPrivateKey: 'QUJD' },
      { DomainSigningSelector: 'sel', DomainSigningPrivateKey: 'QUJD' }, { DomainSigningSelector: 'sel', DomainSigningPrivateKey: 'QUJD', NextSigningKeyLength: 'RSA_2048_BIT' }, {},
    ]],
    [['DkimAttributes'], [{ SigningEnabled: false }, { SigningEnabled: true }]],
    [['MailFromAttributes'], [{ MailFromDomain: 'unrelated.example.org' }, { BehaviorOnMxFailure: 'REJECT_MESSAGE' }, {}]],
    [['FeedbackAttributes'], [{ EmailForwardingEnabled: false }]],
    [['ConfigurationSetAttributes'], [{ ConfigurationSetName: 'cdkpf-no-such-set' }, {}]],
  ],
  receiptruleset: [[['RuleSetName'], NAMES64]],
  receiptrule: [
    [['After'], ['cdkpf-no-such-rule']],
    [['Rule', 'Actions'], [
      [], Array.from({ length: 10 }, (_, i) => addHeader(i)), Array.from({ length: 11 }, (_, i) => addHeader(i)),
      [{ ...addHeader(0), StopAction: { Scope: 'RuleSet' } }], [{}], [bounce('550', '5.1.1')], [bounce('250')], [bounce('550', '5.10.1')],
      [{ StopAction: { Scope: 'RuleSet' } }, addHeader(1)], [{ SNSAction: { TopicArn: ARN_TOPIC_HERE } }],
    ]],
    [['Rule', 'Recipients'], [['example.com'], [], ['a@example.com', 'a@example.com']]],
    [['Rule', 'TlsPolicy'], ['Require', 'REQUIRE']],
    [['Rule', 'Enabled'], [true, false]],
    [['Rule', 'ScanEnabled'], [true]],
  ],
  receiptfilter: [[['Filter', 'Name'], NAMES64]],
  eventdestination: [
    [['EventDestination', 'SnsDestination'], [{ TopicARN: ARN_TOPIC_HERE }, { TopicARN: ARN_TOPIC_ELSEWHERE }]],
    [['EventDestination', 'EventBridgeDestination'], [{ EventBusArn: BUS_DEFAULT }, { EventBusArn: busArn('custom') }]],
    [['EventDestination', 'KinesisFirehoseDestination'], [{ IAMRoleARN: ARN_ROLE, DeliveryStreamARN: ARN_STREAM_HERE }, { IAMRoleARN: ARN_ROLE, DeliveryStreamARN: ARN_STREAM_ELSEWHERE }]],
    [['EventDestination', 'CloudWatchDestination'], [
      { DimensionConfigurations: [{ DimensionName: 'd', DimensionValueSource: 'messageTag', DefaultDimensionValue: 'v' }] },
      { DimensionConfigurations: [] }, {},
    ]],
    [['EventDestination', 'Name'], ['ed', '-ed', 'a'.repeat(65)]],
    [['EventDestination', 'Enabled'], [true, false]],
  ],
};

function* gAdds(kind: Kind, base: P): Gen {
  for (const [at, vals] of ADDS[kind]) {
    if (getAt(base, at) !== undefined) continue;
    for (const v of vals) yield ['add', setAt(base, at, v)];
  }
  // イベント宛先を 1 つだけにする（書かれた宛先を消して別の 1 つ）
  if (kind === 'eventdestination' && isObj(base.EventDestination)) {
    const dests = ['SnsDestination', 'EventBridgeDestination', 'KinesisFirehoseDestination', 'CloudWatchDestination'];
    const stripped = clone(base);
    for (const d of dests) delete stripped.EventDestination[d];
    for (const [at, vals] of ADDS.eventdestination) {
      if (!dests.includes(String(at[1]))) continue;
      for (const v of vals) yield ['swap-destination', setAt(stripped, at, v)];
    }
  }
}

function* gOmission(base: P): Gen {
  for (const [at] of nodes(base)) yield ['omission', deleteAt(base, at)];
}

function* gDuplicates(base: P): Gen {
  for (const [at, v] of nodes(base)) {
    if (!Array.isArray(v) || !v.length) continue;
    yield ['duplication', setAt(base, at, [...v, v[0]])];
  }
}

/** fail テンプレートとの差を 1 か所ずつ pass に持ち込む。 */
function* gFromFail(base: P, fail: P): Gen {
  for (const [at, v] of leaves(fail)) if (JSON.stringify(getAt(base, at)) !== JSON.stringify(v)) yield ['fail-diff', setAt(base, at, v)];
  for (const [at] of nodes(fail)) {
    const v = getAt(fail, at);
    if (getAt(base, at) === undefined && (intrinsic(v) || Array.isArray(v) || isObj(v))) yield ['fail-diff', setAt(base, at, v)];
  }
  for (const [at] of nodes(base)) if (getAt(fail, at) === undefined) yield ['fail-diff', deleteAt(base, at)];
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const ses: ApiFamily = {
  name: 'ses',
  resourceTypes: [...Object.keys(KIND_OF), ...PREREQ_TYPES],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-ses-')).sort(),
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = targetsOf(pass, fail);
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (!ft || ft.Type !== pass.Resources[id].Type) continue;
      for (const [kind, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [kind, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const kind = KIND_OF[pass.Resources[id].Type];
      const base = clone(propsAt(pass, id));
      for (const g of [gValues, gAdds.bind(null, kind), gOmission, gDuplicates]) for (const [k, p] of g(base)) yield [k, withProps(pass, id, p)];
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    for (const id of targetsOf(template)) {
      const props = propsAt(template, id);
      for (const [at] of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => KIND_OF[rs[x]?.Type] !== undefined).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
