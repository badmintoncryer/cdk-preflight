/**
 * emulator-sweep の AWS CodeStar Notifications ファミリー。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートの通知ルールを API で作る（論理 ID 順）:
 *   AWS::CodeStarNotifications::NotificationRule -> CreateNotificationRule（Name / DetailType / EventTypeIds / Resource /
 *                                                   Targets / Status / Tags、項目名は同じ）
 * 受理されたら DescribeNotificationRule で往復を確かめ、DeleteNotificationRule で消す。
 *
 * Resource と Targets が指すものはエミュレータに先に作る（呼び出しのたびに作って消す）。エミュレータ 1.0.1111 は
 * どちらの存在も確かめない（存在しないプロジェクトやトピックでも受理する。実測）が、作っておけば受理/拒否が
 * 「無いものを指した」せいではないと言える:
 *   AWS::CodeBuild::Project        -> CreateProject（NO_SOURCE / NO_ARTIFACTS の最小の代役。サービスロールは
 *                                     codebuild.amazonaws.com を信頼する共有ロールを接続ごとに 1 度作る）
 *   AWS::CodeCommit::Repository    -> CreateRepository（RepositoryName だけ）
 *   AWS::CodeDeploy::Application   -> CreateApplication（ApplicationName と ComputePlatform だけ）
 *   AWS::CodePipeline::Pipeline    -> CreatePipeline（S3 ソースと手動承認の 2 ステージの最小の代役。共有ロールと
 *                                     アーティファクトのバケットを接続ごとに 1 度作る）
 *   AWS::SQS::Queue                -> CreateQueue（名前だけ。SNS の宛先に間違えて書かれるキュー）
 *   AWS::SNS::Topic                -> CreateTopic（TopicName と FifoTopic だけ。暗号化やポリシーは CreateNotificationRule が
 *                                     見ない: 実機でも alias/aws/sns のトピックが作成時に受理される）
 * 代役はルールの判定に関わる性質（種類・名前・FIFO か）だけを写し、それ以外のプロパティは読まない。
 * AWS::SNS::TopicPolicy と AWS::IAM::Role は読み飛ばす（CreateNotificationRule はトピックのポリシーを確かめない。
 * 実機 2026-12-18: codestar-notifications にポリシーの無いトピックでも作成は受理された）。
 * AWS Chatbot の設定（AWS::Chatbot::SlackChannelConfiguration / MicrosoftTeamsChannelConfiguration）は
 * エミュレータに作れない（Slack ワークスペースの承認がアカウントの状態として要る）ので、ARN の形だけの代役にする。
 * それ以外のリソースタイプは MapperError。
 *
 * マッパーは手書き。知らない項目は MapperError（黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。
 * 最上位の EventTypeId / TargetAddress / CreatedBy（スキーマにあるが、ハンドラーの扱いを測っていない書き込み専用の項目）も
 * MapperError。参照は Resource と TargetAddress に限り、Ref / Fn::GetAtt（Arn、TopicArn）/ Fn::Sub / Fn::Join と
 * 擬似パラメータ（AWS::AccountId / AWS::Region / AWS::Partition）を読む。それ以外の組み込み関数は MapperError。
 *
 * アカウント: テンプレートの自アカウント 123456789012 と AWS::AccountId はエミュレータの 000000000000 に読み替える。
 * 名前: 通知ルールの名前はアカウントで一意（実機もエミュレータも ResourceAlreadyExistsException）だが、呼び出しのたびに
 * 消すのでテンプレートの名前をそのまま送る（名前の書式の検査を残すため）。代役の名前は呼び出しごとに乱数を足す。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-* は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import { CodeBuildClient, CreateProjectCommand, DeleteProjectCommand } from '@aws-sdk/client-codebuild';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CodeCommitClient, CreateRepositoryCommand, DeleteRepositoryCommand } from '@aws-sdk/client-codecommit';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CodeDeployClient, CreateApplicationCommand, DeleteApplicationCommand } from '@aws-sdk/client-codedeploy';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CodePipelineClient, CreatePipelineCommand, DeletePipelineCommand } from '@aws-sdk/client-codepipeline';
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CodestarNotificationsClient, CreateNotificationRuleCommand, DeleteNotificationRuleCommand, DescribeNotificationRuleCommand,
} from '@aws-sdk/client-codestar-notifications';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateRoleCommand, GetRoleCommand, IAMClient } from '@aws-sdk/client-iam';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateBucketCommand, HeadBucketCommand, S3Client } from '@aws-sdk/client-s3';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateTopicCommand, DeleteTopicCommand, SNSClient } from '@aws-sdk/client-sns';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateQueueCommand, DeleteQueueCommand, SQSClient } from '@aws-sdk/client-sqs';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

// ---------------------------------------------------------------- constants

const RULE_TYPE = 'AWS::CodeStarNotifications::NotificationRule';
const REGION = 'us-east-1';
export const EMULATOR_ACCOUNT = '000000000000';
const TEMPLATE_ACCOUNT = '123456789012';

/** 代役を作るリソースタイプ。 */
export type StandIn = 'codebuild' | 'codecommit' | 'codedeploy' | 'codepipeline' | 'topic' | 'queue' | 'slack' | 'teams';
export const STAND_IN: Readonly<Record<string, StandIn>> = {
  'AWS::CodeBuild::Project': 'codebuild',
  'AWS::CodeCommit::Repository': 'codecommit',
  'AWS::CodeDeploy::Application': 'codedeploy',
  'AWS::CodePipeline::Pipeline': 'codepipeline',
  'AWS::SNS::Topic': 'topic',
  'AWS::SQS::Queue': 'queue',
  'AWS::Chatbot::SlackChannelConfiguration': 'slack',
  'AWS::Chatbot::MicrosoftTeamsChannelConfiguration': 'teams',
};
/** 読み飛ばすリソースタイプ（CreateNotificationRule の判定に関わらない）。 */
const IGNORED = new Set(['AWS::SNS::TopicPolicy', 'AWS::IAM::Role']);

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------- mapper helpers

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

const localize = (s: string): string => s.split(TEMPLATE_ACCOUNT).join(EMULATOR_ACCOUNT);

function obj(v: unknown, where: string): Record<string, any> {
  if (!isObj(v)) throw new MapperError(`${where}: not an object`);
  return v;
}

function plain(v: unknown, where: string): string {
  if (typeof v === 'string') return localize(v);
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  if (isObj(v)) throw new MapperError(`${where}: intrinsic ${Object.keys(v)[0]} is not supported here`);
  throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
}

/** 代役の値を後で差し込む印（`{{ref:X}}` は Ref の値、`{{arn:X}}` は ARN）。 */
const REF_TOKEN = /\{\{(ref|arn):([A-Za-z0-9]+)\}\}/g;

const PSEUDO: Readonly<Record<string, string>> = { 'AWS::AccountId': EMULATOR_ACCOUNT, 'AWS::Region': REGION, 'AWS::Partition': 'aws', 'AWS::URLSuffix': 'amazonaws.com' };

/**
 * Resource / TargetAddress の値を文字列にする。参照は代役の印にし、call で作った代役の名前・ARN に置き換える。
 * Ref の値は CloudFormation と同じ: トピックとチャットの設定は ARN、それ以外は名前。
 */
export function refString(v: unknown, where: string, rs: Record<string, any>): string {
  const standIn = (id: string): StandIn => {
    const s = STAND_IN[rs[id]?.Type];
    if (s === undefined) throw new MapperError(`${where}: reference to ${id} (${rs[id]?.Type ?? 'not in the template'}) is not supported`);
    return s;
  };
  const refOf = (id: string): string => {
    if (PSEUDO[id] !== undefined) return PSEUDO[id];
    const s = standIn(id);
    return s === 'topic' || s === 'slack' || s === 'teams' ? `{{arn:${id}}}` : `{{ref:${id}}}`;
  };
  if (typeof v === 'string') return localize(v);
  if (!isObj(v)) throw new MapperError(`${where}: not a string: ${JSON.stringify(v)}`);
  const ks = Object.keys(v);
  if (ks.length !== 1) throw new MapperError(`${where}: not a string`);
  const [k] = ks;
  const x = v[k];
  if (k === 'Ref') {
    if (typeof x !== 'string') throw new MapperError(`${where}: Ref to a non-string`);
    return refOf(x);
  }
  if (k === 'Fn::GetAtt') {
    const [id, att] = Array.isArray(x) ? x : typeof x === 'string' ? x.split('.') : [];
    const s = standIn(String(id));
    const ok = (att === 'Arn' && s !== 'codedeploy' && s !== 'codepipeline' && s !== 'topic') || (att === 'TopicArn' && s === 'topic');
    if (!ok) throw new MapperError(`${where}: Fn::GetAtt ${id}.${att} is not supported`);
    return `{{arn:${id}}}`;
  }
  if (k === 'Fn::Sub') {
    if (typeof x !== 'string') throw new MapperError(`${where}: Fn::Sub with a variable map is not supported`);
    return localize(x.replace(/\$\{([^}!]+)\}/g, (_m, name: string) => {
      if (name.includes('.')) {
        const [id, att] = name.split('.');
        return refString({ 'Fn::GetAtt': [id, att] }, where, rs);
      }
      return refOf(name);
    }));
  }
  if (k === 'Fn::Join') {
    if (!Array.isArray(x) || x.length !== 2 || typeof x[0] !== 'string' || !Array.isArray(x[1])) throw new MapperError(`${where}: malformed Fn::Join`);
    return x[1].map((e: unknown, i: number) => refString(e, `${where}.Fn::Join[${i}]`, rs)).join(x[0]);
  }
  throw new MapperError(`${where}: intrinsic ${k} is not supported`);
}

// ---------------------------------------------------------------- mapper

export interface StandInSpec {
  readonly id: string;
  readonly kind: StandIn;
  /** テンプレートが書いた名前（無ければ論理 ID から作る）。 */
  readonly name?: string;
  readonly fifo?: boolean;
  readonly computePlatform?: string;
}

export interface CsnCall {
  readonly id: string;
  readonly input: Record<string, any>;
}

export interface CsnInput {
  readonly standIns: StandInSpec[];
  readonly calls: CsnCall[];
}

export function mapRule(p: Record<string, any>, where: string, rs: Record<string, any>): Record<string, any> {
  only(p, ['Name', 'DetailType', 'EventTypeIds', 'Resource', 'Targets', 'Status', 'Tags'], where);
  const out: Record<string, any> = {};
  for (const k of ['Name', 'DetailType', 'Status'] as const) if (p[k] !== undefined) out[k] = plain(p[k], `${where}.${k}`);
  if (p.EventTypeIds !== undefined) {
    if (!Array.isArray(p.EventTypeIds)) throw new MapperError(`${where}.EventTypeIds: not a list`);
    out.EventTypeIds = p.EventTypeIds.map((e: unknown, i: number) => plain(e, `${where}.EventTypeIds[${i}]`));
  }
  if (p.Resource !== undefined) out.Resource = refString(p.Resource, `${where}.Resource`, rs);
  if (p.Targets !== undefined) {
    if (!Array.isArray(p.Targets)) throw new MapperError(`${where}.Targets: not a list`);
    out.Targets = p.Targets.map((t: unknown, i: number) => {
      const w = `${where}.Targets[${i}]`;
      const o = obj(t, w);
      only(o, ['TargetType', 'TargetAddress'], w);
      const r: Record<string, string> = {};
      if (o.TargetType !== undefined) r.TargetType = plain(o.TargetType, `${w}.TargetType`);
      if (o.TargetAddress !== undefined) r.TargetAddress = refString(o.TargetAddress, `${w}.TargetAddress`, rs);
      return r;
    });
  }
  if (p.Tags !== undefined) {
    const tg = obj(p.Tags, `${where}.Tags`);
    out.Tags = Object.fromEntries(Object.entries(tg).map(([k, v]) => [k, plain(v, `${where}.Tags.${k}`)]));
  }
  return out;
}

function standInSpec(id: string, res: Record<string, any>): StandInSpec {
  const kind = STAND_IN[res.Type];
  const p = isObj(res.Properties) ? res.Properties : {};
  const nameKey = { codebuild: 'Name', codecommit: 'RepositoryName', codedeploy: 'ApplicationName', codepipeline: 'Name', topic: 'TopicName', queue: 'QueueName', slack: 'ConfigurationName', teams: 'ConfigurationName' }[kind];
  const name = typeof p[nameKey] === 'string' ? p[nameKey] : undefined;
  const fifo = kind === 'topic' && (p.FifoTopic === true || p.FifoTopic === 'true') ? true : undefined;
  const computePlatform = kind === 'codedeploy' && typeof p.ComputePlatform === 'string' ? p.ComputePlatform : undefined;
  return { id, kind, ...(name === undefined ? {} : { name }), ...(fifo ? { fifo } : {}), ...(computePlatform ? { computePlatform } : {}) };
}

export function targetsOf(template: any): string[] {
  const rs: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const others = Object.keys(rs).filter((k) => rs[k]?.Type !== RULE_TYPE && STAND_IN[rs[k]?.Type] === undefined && !IGNORED.has(rs[k]?.Type));
  if (others.length) throw new MapperError(`resources the family cannot stand in for: ${others.map((k) => `${k} (${rs[k]?.Type})`).join(', ')}`);
  const ids = Object.keys(rs).filter((k) => rs[k].Type === RULE_TYPE).sort();
  if (!ids.length) throw new MapperError('no notification rule in the template');
  return ids;
}

export function toApiInput(template: any): CsnInput {
  const rs: Record<string, any> = template.Resources;
  const calls: CsnCall[] = [];
  const used = new Set<string>();
  for (const id of targetsOf(template)) {
    const res = rs[id];
    only(res, ['Type', 'Properties', 'DependsOn', 'DeletionPolicy', 'UpdateReplacePolicy', 'Metadata'], id);
    const where = `${id}.Properties`;
    const props = res.Properties === undefined ? {} : obj(res.Properties, where);
    const input = mapRule(props, where, rs);
    for (const m of JSON.stringify(input).matchAll(REF_TOKEN)) used.add(m[2]);
    calls.push({ id, input });
  }
  const standIns = [...used].sort().map((id) => standInSpec(id, rs[id]));
  return { standIns, calls };
}

// ---------------------------------------------------------------- emulator call

interface Clients {
  readonly csn: CodestarNotificationsClient;
  readonly cb: CodeBuildClient;
  readonly cc: CodeCommitClient;
  readonly cd: CodeDeployClient;
  readonly cp: CodePipelineClient;
  readonly sns: SNSClient;
  readonly sqs: SQSClient;
  readonly iam: IAMClient;
  readonly s3: S3Client;
  shared?: Promise<void>;
}
const clients = new WeakMap<EmulatorConnection, Clients>();
function cs(conn: EmulatorConnection): Clients {
  let c = clients.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = {
      csn: new CodestarNotificationsClient(clientConfig(conn)),
      cb: new CodeBuildClient(clientConfig(conn)),
      cc: new CodeCommitClient(clientConfig(conn)),
      cd: new CodeDeployClient(clientConfig(conn)),
      cp: new CodePipelineClient(clientConfig(conn)),
      sns: new SNSClient(clientConfig(conn)),
      sqs: new SQSClient(clientConfig(conn)),
      iam: new IAMClient(clientConfig(conn)),
      s3: new S3Client({ ...clientConfig(conn), forcePathStyle: true }),
    };
    for (const cl of [c.csn, c.cb, c.cc, c.cd, c.cp, c.sns, c.sqs, c.iam, c.s3]) localOnly(cl as any, host);
    clients.set(conn, c);
  }
  return c;
}

const CB_ROLE = 'cdkpf-csn-codebuild';
const CP_ROLE = 'cdkpf-csn-codepipeline';
const CP_BUCKET = 'cdkpf-csn-artifacts-000000000000';
const trust = (svc: string) => JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: svc }, Action: 'sts:AssumeRole' }] });

/** 代役が要るアカウントの状態（共有ロール 2 つとアーティファクトのバケット）を接続ごとに 1 度作る。 */
function ensureShared(c: Clients): Promise<void> {
  if (!c.shared) {
    c.shared = (async () => {
      for (const [role, svc] of [[CB_ROLE, 'codebuild.amazonaws.com'], [CP_ROLE, 'codepipeline.amazonaws.com']]) {
        try { await c.iam.send(new GetRoleCommand({ RoleName: role })); } catch { await c.iam.send(new CreateRoleCommand({ RoleName: role, AssumeRolePolicyDocument: trust(svc) })); }
      }
      try { await c.s3.send(new HeadBucketCommand({ Bucket: CP_BUCKET })); } catch { await c.s3.send(new CreateBucketCommand({ Bucket: CP_BUCKET })); }
    })();
    c.shared.catch(() => { c.shared = undefined; });
  }
  return c.shared;
}

const suffix = () => randomBytes(3).toString('hex');

/** 代役を作り、Ref の値と ARN を返す。cleanup に消し方を積む。 */
async function createStandIn(c: Clients, s: StandInSpec, cleanup: (() => Promise<unknown>)[]): Promise<{ ref: string; arn: string }> {
  const base = (s.name ?? `cdkpf-csn-${s.id}`).replace(/\.fifo$/, '').slice(0, 50);
  const name = `${base}-${suffix()}`;
  const arnOf = (svc: string, res: string) => `arn:aws:${svc}:${REGION}:${EMULATOR_ACCOUNT}:${res}`;
  switch (s.kind) {
    case 'codebuild': {
      const r = await c.cb.send(new CreateProjectCommand({
        name, source: { type: 'NO_SOURCE', buildspec: 'version: 0.2\nphases:\n  build:\n    commands:\n      - echo ok\n' }, artifacts: { type: 'NO_ARTIFACTS' },
        environment: { type: 'LINUX_CONTAINER', computeType: 'BUILD_GENERAL1_SMALL', image: 'aws/codebuild/standard:7.0' },
        serviceRole: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/${CB_ROLE}`,
      }));
      cleanup.push(() => c.cb.send(new DeleteProjectCommand({ name })));
      return { ref: name, arn: r.project?.arn ?? arnOf('codebuild', `project/${name}`) };
    }
    case 'codecommit': {
      const r = await c.cc.send(new CreateRepositoryCommand({ repositoryName: name }));
      cleanup.push(() => c.cc.send(new DeleteRepositoryCommand({ repositoryName: name })));
      return { ref: r.repositoryMetadata?.repositoryId ?? name, arn: r.repositoryMetadata?.Arn ?? arnOf('codecommit', name) };
    }
    case 'codedeploy': {
      await c.cd.send(new CreateApplicationCommand({ applicationName: name, computePlatform: (s.computePlatform ?? 'Server') as any }));
      cleanup.push(() => c.cd.send(new DeleteApplicationCommand({ applicationName: name })));
      return { ref: name, arn: arnOf('codedeploy', `application:${name}`) };
    }
    case 'codepipeline': {
      await c.cp.send(new CreatePipelineCommand({
        pipeline: {
          name, roleArn: `arn:aws:iam::${EMULATOR_ACCOUNT}:role/${CP_ROLE}`, artifactStore: { type: 'S3', location: CP_BUCKET },
          stages: [
            { name: 'Source', actions: [{ name: 'S', actionTypeId: { category: 'Source', owner: 'AWS', provider: 'S3', version: '1' }, configuration: { S3Bucket: CP_BUCKET, S3ObjectKey: 'src.zip' }, outputArtifacts: [{ name: 'src' }] }] },
            { name: 'Approve', actions: [{ name: 'A', actionTypeId: { category: 'Approval', owner: 'AWS', provider: 'Manual', version: '1' } }] },
          ],
        },
      }));
      cleanup.push(() => c.cp.send(new DeletePipelineCommand({ name })));
      return { ref: name, arn: arnOf('codepipeline', name) };
    }
    case 'topic': {
      const topicName = s.fifo ? `${name}.fifo` : name;
      const r = await c.sns.send(new CreateTopicCommand({ Name: topicName, ...(s.fifo ? { Attributes: { FifoTopic: 'true' } } : {}) }));
      const arn = r.TopicArn ?? arnOf('sns', topicName);
      cleanup.push(() => c.sns.send(new DeleteTopicCommand({ TopicArn: arn })));
      return { ref: arn, arn };
    }
    case 'queue': {
      const r = await c.sqs.send(new CreateQueueCommand({ QueueName: name }));
      const url = r.QueueUrl ?? '';
      cleanup.push(() => c.sqs.send(new DeleteQueueCommand({ QueueUrl: url })));
      return { ref: url, arn: arnOf('sqs', name) };
    }
    default: {
      const arn = `arn:aws:chatbot::${EMULATOR_ACCOUNT}:chat-configuration/${s.kind === 'slack' ? 'slack-channel' : 'microsoft-teams-channel'}/${name}`;
      return { ref: arn, arn };
    }
  }
}

/** 印を代役の値に置き換える。 */
export function fill(v: unknown, values: Record<string, { ref: string; arn: string }>): any {
  if (typeof v === 'string') return v.replace(REF_TOKEN, (_m, k: 'ref' | 'arn', id: string) => values[id][k]);
  if (Array.isArray(v)) return v.map((x) => fill(x, values));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fill(x, values)]));
  return v;
}

/** 往復比較用の形: EventTypeIds は EventTypes[].EventTypeId の集合、Targets は (TargetType, TargetAddress) の集合で比べる。 */
export function roundTripView(input: Record<string, any>): Record<string, any> {
  const { EventTypeIds, Targets, ...rest } = input;
  const v: Record<string, any> = clone(rest);
  if (EventTypeIds !== undefined) v.EventTypeIds = [...new Set(EventTypeIds as string[])].sort();
  if (Targets !== undefined) v.Targets = [...new Set((Targets as any[]).map((t) => `${t.TargetType}|${t.TargetAddress}`))].sort();
  return v;
}

function describedView(d: Record<string, any>): Record<string, any> {
  return {
    Name: d.Name, DetailType: d.DetailType, Resource: d.Resource, Status: d.Status, Tags: d.Tags,
    EventTypeIds: [...new Set((d.EventTypes ?? []).map((e: any) => e.EventTypeId))].sort(),
    Targets: [...new Set((d.Targets ?? []).map((t: any) => `${t.TargetType}|${t.TargetAddress}`))].sort(),
  };
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let mapped: CsnInput;
  try {
    mapped = toApiInput(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const c = cs(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  try {
    const values: Record<string, { ref: string; arn: string }> = {};
    if (mapped.standIns.some((s) => s.kind === 'codebuild' || s.kind === 'codepipeline')) {
      try { await ensureShared(c); } catch (e) { return fail('shared', e); }
    }
    for (const s of mapped.standIns) {
      try { values[s.id] = await createStandIn(c, s, cleanup); } catch (e) { return fail(`stand-in:${s.id}`, e); }
    }
    for (const x of mapped.calls) {
      const input = fill(x.input, values);
      let arn: string | undefined;
      try {
        arn = (await c.csn.send(new CreateNotificationRuleCommand(input))).Arn;
        const a = arn;
        cleanup.push(() => c.csn.send(new DeleteNotificationRuleCommand({ Arn: a })));
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`create:${x.id}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: `${x.id}: ${se.message}` };
      }
      try {
        const d = await c.csn.send(new DescribeNotificationRuleCommand({ Arn: arn }));
        mismatches.push(...subsetMismatches(canonicalJson(roundTripView(input)), canonicalJson(describedView(d)), `${x.id}.`));
      } catch (e) {
        return fail(`get:${x.id}`, e);
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    for (const f of cleanup.reverse()) await f().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- template helpers

const propsAt = (t: any, id: string): Record<string, any> => t.Resources[id].Properties ?? {};

function withProps(t: any, id: string, props: Record<string, any>): any {
  const n = clone(t);
  n.Resources[id].Properties = clone(props);
  return n;
}

function* nodes(v: unknown, at: string[] = []): Iterable<string[]> {
  if (!isObj(v)) return;
  for (const [k, x] of Object.entries(v)) {
    yield [...at, k];
    yield* nodes(x, [...at, k]);
  }
}

function deleteAt(props: Record<string, any>, at: string[]): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) o = o[k];
  delete o[at[at.length - 1]];
  return n;
}

function setAt(props: Record<string, any>, at: string[], value: unknown): Record<string, any> {
  const n = clone(props);
  let o: any = n;
  for (const k of at.slice(0, -1)) { if (!isObj(o[k])) o[k] = {}; o = o[k]; }
  o[at[at.length - 1]] = clone(value);
  return n;
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

const a = (n: number, ch = 'a') => ch.repeat(n);

export const NAMES: unknown[] = ['', 'n', a(64), a(65), 'my rule', ' lead', 'trail ', 'n_1-x', 'n.1', 'n/1', 'n:1', 'n@1', 'ルール', '   '];
export const DETAIL_TYPES: unknown[] = ['BASIC', 'FULL', 'basic', 'Full', 'NONE', ''];
export const STATUSES: unknown[] = ['ENABLED', 'DISABLED', 'enabled', 'PAUSED', ''];

/** 各サービスのイベントタイプ（ListEventTypes の値の一部）。資源の種類との組み合わせを変える。 */
export const EVENTS: Readonly<Record<string, string[]>> = {
  codebuild: ['codebuild-project-build-state-succeeded', 'codebuild-project-build-state-failed', 'codebuild-project-build-phase-success'],
  codecommit: ['codecommit-repository-comments-on-commits', 'codecommit-repository-pull-request-created', 'codecommit-repository-branches-and-tags-created'],
  codedeploy: ['codedeploy-application-deployment-succeeded', 'codedeploy-application-deployment-failed', 'codedeploy-application-deployment-started'],
  codepipeline: ['codepipeline-pipeline-pipeline-execution-failed', 'codepipeline-pipeline-manual-approval-needed', 'codepipeline-pipeline-stage-execution-started'],
};
const ALL_EVENTS = Object.values(EVENTS).flat();
export const ODD_EVENTS: unknown[] = ['', 'bogus', 'codebuild-project-build-state-bogus', 'CODEBUILD-PROJECT-BUILD-STATE-SUCCEEDED', a(200), a(201), 'codebuild-project-build-state-succeeded '];

const TOPIC = 'arn:aws:sns:us-east-1:123456789012:cdkpf-csn-topic';
const SLACK = 'arn:aws:chatbot::123456789012:chat-configuration/slack-channel/cdkpf';
const TEAMS = 'arn:aws:chatbot::123456789012:chat-configuration/microsoft-teams-channel/cdkpf';
export const TARGETS: unknown[] = [
  [], [{ TargetType: 'SNS', TargetAddress: TOPIC }], [{ TargetType: 'sns', TargetAddress: TOPIC }], [{ TargetType: 'SQS', TargetAddress: TOPIC }],
  [{ TargetType: 'SNS', TargetAddress: 'not-an-arn' }], [{ TargetType: 'SNS', TargetAddress: SLACK }], [{ TargetType: 'SNS', TargetAddress: 'arn:aws:sqs:us-east-1:123456789012:q' }],
  [{ TargetType: 'AWSChatbotSlack', TargetAddress: SLACK }], [{ TargetType: 'AWSChatbotSlack', TargetAddress: TOPIC }], [{ TargetType: 'AWSChatbotSlack', TargetAddress: TEAMS }],
  [{ TargetType: 'AWSChatbotMicrosoftTeams', TargetAddress: TEAMS }], [{ TargetType: 'AWSChatbotMicrosoftTeams', TargetAddress: SLACK }],
  [{ TargetType: 'SNS', TargetAddress: 'arn:aws:sns:us-east-1:111122223333:t' }], [{ TargetType: 'SNS', TargetAddress: 'arn:aws:sns:us-west-2:123456789012:t' }],
  [{ TargetType: 'SNS', TargetAddress: `${TOPIC}.fifo` }], [{ TargetType: 'SNS', TargetAddress: '' }], [{ TargetType: '', TargetAddress: TOPIC }],
  [{ TargetType: 'SNS', TargetAddress: TOPIC }, { TargetType: 'SNS', TargetAddress: TOPIC }],
  Array.from({ length: 10 }, (_, i) => ({ TargetType: 'SNS', TargetAddress: `${TOPIC}-${i}` })),
  Array.from({ length: 11 }, (_, i) => ({ TargetType: 'SNS', TargetAddress: `${TOPIC}-${i}` })),
];

export const RESOURCES: unknown[] = [
  'arn:aws:codebuild:us-east-1:123456789012:project/p', 'arn:aws:codecommit:us-east-1:123456789012:r', 'arn:aws:codedeploy:us-east-1:123456789012:application:a',
  'arn:aws:codepipeline:us-east-1:123456789012:p', 'arn:aws:codebuild:us-west-2:123456789012:project/p', 'arn:aws:codebuild:us-east-1:111122223333:project/p',
  'arn:aws:sns:us-east-1:123456789012:t', 'arn:aws:s3:::bucket', 'arn:aws:codebuild:us-east-1:123456789012:report-group/r', 'not-an-arn', '',
  'arn:aws:codedeploy:us-east-1:123456789012:deploymentgroup:a/g', 'arn:aws-cn:codebuild:cn-north-1:123456789012:project/p',
];

export const TAG_VALUES: unknown[] = [{}, { k: 'v' }, { k: '' }, { 'aws:x': 'v' }, { 'AWS:x': 'v' }, { [a(128)]: 'v' }, { [a(129)]: 'v' }, { k: a(256) }, { k: a(257) },
  { 'k*': 'v' }, Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`k${i}`, 'v'])), Object.fromEntries(Array.from({ length: 51 }, (_, i) => [`k${i}`, 'v']))];

/** fail から pass への差分を 1 か所ずつ持ち込む。 */
function* gFromFail(pass: Props, fail: Props): Gen {
  const leaves = (v: unknown, at: string[] = []): [string[], unknown][] => (isObj(v) && Object.keys(v).length
    ? Object.entries(v).flatMap(([k, x]) => leaves(x, [...at, k])) : [[at, v]]);
  const get = (o: unknown, at: string[]) => at.reduce<any>((x, k) => (isObj(x) ? x[k] : undefined), o);
  for (const [at, v] of leaves(fail)) {
    if (!at.length || JSON.stringify(get(pass, at)) === JSON.stringify(v)) continue;
    yield ['from-fail', setAt(pass, at, v)];
  }
  for (const [at] of leaves(pass)) if (at.length && get(fail, at) === undefined) yield ['from-fail-omission', deleteAt(pass, at)];
}

function* gOmission(base: Props): Gen {
  for (const at of nodes(base)) yield ['omission', deleteAt(base, at)];
}

/** Resource の種類を判る範囲で（リテラル ARN のサービス名、または代役の種類）。 */
function resourceKind(t: any, p: Props): string | undefined {
  const r = p.Resource;
  if (typeof r === 'string') return r.split(':')[2];
  const id = isObj(r) ? (r.Ref ?? (Array.isArray(r['Fn::GetAtt']) ? r['Fn::GetAtt'][0] : undefined)) : undefined;
  return id === undefined ? undefined : STAND_IN[t.Resources?.[id]?.Type];
}

function* gRule(t: any, base: Props): Gen {
  for (const v of NAMES) yield ['name', { ...clone(base), Name: v }];
  for (const v of DETAIL_TYPES) yield ['detail-type', { ...clone(base), DetailType: v }];
  for (const v of STATUSES) yield ['status', { ...clone(base), Status: v }];
  const own = EVENTS[resourceKind(t, base) ?? ''] ?? [];
  yield ['events-empty', { ...clone(base), EventTypeIds: [] }];
  for (const e of [...ALL_EVENTS, ...ODD_EVENTS]) yield [own.includes(e as string) ? 'events-own' : 'events-other', { ...clone(base), EventTypeIds: [e] }];
  if (own.length) {
    yield ['events-all-own', { ...clone(base), EventTypeIds: [...own] }];
    yield ['events-duplicate', { ...clone(base), EventTypeIds: [own[0], own[0]] }];
    for (const kind of Object.keys(EVENTS)) if (EVENTS[kind] !== own) yield ['events-mixed', { ...clone(base), EventTypeIds: [own[0], EVENTS[kind][0]] }];
  }
  for (const v of TARGETS) yield ['targets', { ...clone(base), Targets: clone(v) }];
  for (const v of RESOURCES) yield ['resource', { ...clone(base), Resource: v }];
  for (const v of TAG_VALUES) yield ['tags', { ...clone(base), Tags: clone(v) }];
}

/** 2 つ目の通知ルール（同じ名前 / 別の名前）。名前の一意性を見る。 */
function* gSecond(t: any, id: string): Iterable<Mutant> {
  const p = clone(t.Resources[id].Properties ?? {});
  const twin = (props: Props) => { const n = clone(t); n.Resources[`${id}Twin`] = { Type: RULE_TYPE, Properties: props }; return n; };
  yield ['second-same-name', twin(p)];
  yield ['second-other-name', twin({ ...p, Name: `${String(p.Name ?? 'n').slice(0, 56)}-two` })];
}

/** Resource / Target を種類の違う代役に付け替える（テンプレートの中のリソースとして）。 */
function* gStandIns(t: any, id: string): Iterable<Mutant> {
  const p = t.Resources[id].Properties ?? {};
  const add = (extra: Record<string, any>, props: Props): any => {
    const n = clone(t);
    Object.assign(n.Resources, clone(extra));
    n.Resources[id].Properties = clone(props);
    return n;
  };
  const withRes = (type: string, res: unknown, kind: string) => add({ CsnRes: { Type: type, Properties: {} } }, { ...p, Resource: res, EventTypeIds: [EVENTS[kind][0]] });
  yield ['stand-in-resource', withRes('AWS::CodeBuild::Project', { 'Fn::GetAtt': ['CsnRes', 'Arn'] }, 'codebuild')];
  yield ['stand-in-resource', withRes('AWS::CodeCommit::Repository', { 'Fn::GetAtt': ['CsnRes', 'Arn'] }, 'codecommit')];
  yield ['stand-in-resource', withRes('AWS::CodeDeploy::Application', { 'Fn::Sub': 'arn:${AWS::Partition}:codedeploy:${AWS::Region}:${AWS::AccountId}:application:${CsnRes}' }, 'codedeploy')];
  yield ['stand-in-resource', withRes('AWS::CodePipeline::Pipeline', { 'Fn::Sub': 'arn:${AWS::Partition}:codepipeline:${AWS::Region}:${AWS::AccountId}:${CsnRes}' }, 'codepipeline')];
  // 種類の合わないイベント（代役が実在しても受理されるか）
  for (const [type, res, kind] of [['AWS::CodeBuild::Project', { 'Fn::GetAtt': ['CsnRes', 'Arn'] }, 'codedeploy'], ['AWS::CodeCommit::Repository', { 'Fn::GetAtt': ['CsnRes', 'Arn'] }, 'codebuild']] as const) {
    yield ['stand-in-mismatch', add({ CsnRes: { Type: type, Properties: {} } }, { ...p, Resource: res, EventTypeIds: [EVENTS[kind][0]] })];
  }
  // トピックの代役（標準 / FIFO）とチャットの設定
  yield ['stand-in-target', add({ CsnTopic: { Type: 'AWS::SNS::Topic', Properties: {} } }, { ...p, Targets: [{ TargetType: 'SNS', TargetAddress: { Ref: 'CsnTopic' } }] })];
  yield ['stand-in-target', add({ CsnTopic: { Type: 'AWS::SNS::Topic', Properties: { FifoTopic: true } } }, { ...p, Targets: [{ TargetType: 'SNS', TargetAddress: { Ref: 'CsnTopic' } }] })];
  yield ['stand-in-target', add({ CsnChat: { Type: 'AWS::Chatbot::SlackChannelConfiguration', Properties: {} } }, { ...p, Targets: [{ TargetType: 'AWSChatbotSlack', TargetAddress: { Ref: 'CsnChat' } }] })];
  yield ['stand-in-target', add({ CsnChat: { Type: 'AWS::Chatbot::SlackChannelConfiguration', Properties: {} } }, { ...p, Targets: [{ TargetType: 'SNS', TargetAddress: { Ref: 'CsnChat' } }] })];
}

// ---------------------------------------------------------------- known gaps

export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

export const codestarnotifications: ApiFamily = {
  name: 'codestarnotifications',
  resourceTypes: [RULE_TYPE, ...Object.keys(STAND_IN), ...IGNORED],
  selectRules: (ids) => ids.filter((id) => id.startsWith('pf-codestar-notification-')).sort(),
  translationLoss: {},
  notApplicable: {
    'pf-codestar-notification-sns-aws-managed-key': 'the rule is about delivery after CREATE_COMPLETE (a probe runs a build and waits for the message); CreateNotificationRule accepts the encrypted topic on AWS too',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(_ruleId, pass, fail): Iterable<Mutant> {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const ids = Object.keys(pass?.Resources ?? {}).filter((x) => pass.Resources[x]?.Type === RULE_TYPE).sort();
    for (const id of ids) {
      const ft = fail?.Resources?.[id];
      if (ft && ft.Type === RULE_TYPE) for (const [k, p] of gFromFail(propsAt(pass, id), propsAt(fail, id))) yield [k, withProps(pass, id, p)];
    }
    for (const id of ids) {
      const base = clone(propsAt(pass, id));
      for (const [k, p] of gOmission(base)) yield [k, withProps(pass, id, p)];
      for (const [k, p] of gRule(pass, base)) yield [k, withProps(pass, id, p)];
      yield* gSecond(pass, id);
      yield* gStandIns(pass, id);
    }
  },
  *removalCandidates(template): Iterable<Mutant> {
    let ids: string[];
    try { ids = targetsOf(template); } catch { return; }
    for (const id of ids) {
      if (ids.length > 1) { const n = clone(template); delete n.Resources[id]; yield [`remove ${id}`, n]; }
      const props = propsAt(template, id);
      for (const at of nodes(props)) yield [`remove ${id}.${at.join('.')}`, withProps(template, id, deleteAt(props, at))];
    }
  },
  focus: (template) => {
    const rs: Record<string, any> = template?.Resources ?? {};
    return Object.fromEntries(Object.keys(rs).sort().filter((x) => rs[x]?.Type === RULE_TYPE).map((x) => [x, rs[x].Properties ?? {}]));
  },
};
