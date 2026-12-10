/**
 * emulator-sweep の ECR リポジトリ ファミリー。
 *
 *   AWS::ECR::Repository                -> CreateRepository（名前・タグ・ImageTagMutability と除外フィルタ・スキャン設定・暗号化）、
 *                                          続けて PutLifecyclePolicy（LifecyclePolicy）と SetRepositoryPolicy（RepositoryPolicyText）。
 *                                          読み戻しは DescribeRepositories / GetLifecyclePolicy / GetRepositoryPolicy / ListTagsForResource、
 *                                          最後に DeleteRepository（force）。
 *   AWS::ECR::RepositoryCreationTemplate -> CreateRepositoryCreationTemplate、DescribeRepositoryCreationTemplates で読み戻し、削除。
 *   AWS::ECR::ReplicationConfiguration   -> PutReplicationConfiguration、DescribeRegistry で読み戻し、空の rules で戻す。
 *   AWS::KMS::Key（前提リソース）         -> Properties が空（PendingWindowInDays だけは可）のものだけ CreateKey。KmsKey の Ref（キー ID）/ Fn::GetAtt Arn に使う。
 *                                          後で ScheduleKeyDeletion（7 日）。
 *
 * AWS::ECR::RegistryPolicy もエミュレータは実装している（PutRegistryPolicy、2026-12-10 実測）が、このパックに
 * そのリソースタイプのルールが無いので写していない（変異の母体になる pass テンプレートが無い）。
 *
 * マッパーは手書きで、CloudFormation の名前を API の名前に写す（ImageTagMutabilityExclusionFilterType -> filterType など）。
 * 知らない項目は MapperError（黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる）。
 * EmptyOnDelete だけは CloudFormation の削除時の振る舞いで、作成時の API 入力に対応が無いので読んで捨てる
 * （後片付けは常に force で消す）。RepositoryPolicyText は CloudFormation と同じくオブジェクトなら JSON 文字列にする。
 *
 * 組み込み関数は Ref の AWS::AccountId / AWS::Region / AWS::Partition、${AWS::...} だけの Fn::Sub、テンプレート中の
 * AWS::KMS::Key への Ref / Fn::GetAtt Arn だけを解決する。値はエミュレータのアカウント（000000000000）と us-east-1。
 * 同梱エンジンは同じテンプレートを 123456789012 / us-east-1 として読むので、自アカウントは必ず Ref で書くこと
 * （リテラルの 123456789012 はエミュレータから見ると他アカウント）。
 */
import { randomBytes } from 'crypto';
// scripts/ は開発時だけ走る（client-ecr / client-kms は emulator-sweep 用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  CreateRepositoryCommand,
  CreateRepositoryCreationTemplateCommand,
  DeleteRepositoryCommand,
  DeleteRepositoryCreationTemplateCommand,
  DescribeRegistryCommand,
  DescribeRepositoriesCommand,
  DescribeRepositoryCreationTemplatesCommand,
  ECRClient,
  GetLifecyclePolicyCommand,
  GetRepositoryPolicyCommand,
  ListTagsForResourceCommand,
  PutLifecyclePolicyCommand,
  PutReplicationConfigurationCommand,
  SetRepositoryPolicyCommand,
} from '@aws-sdk/client-ecr';
// eslint-disable-next-line import/no-extraneous-dependencies
import { CreateKeyCommand, KMSClient, ScheduleKeyDeletionCommand } from '@aws-sdk/client-kms';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';

export const EMULATOR_ACCOUNT = '000000000000';
export const EMULATOR_REGION = 'us-east-1';

const REPO = 'AWS::ECR::Repository';
const RCT = 'AWS::ECR::RepositoryCreationTemplate';
const REPL = 'AWS::ECR::ReplicationConfiguration';
const KEY = 'AWS::KMS::Key';

// ---------------------------------------------------------------- mapper

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

/** テンプレート中の KMS キーの ID / ARN の置き場所。call() が CreateKey の結果で置き換える。 */
export const keyToken = (logicalId: string, attr: 'Id' | 'Arn') => `{{cdkpf:${logicalId}.${attr}}}`;

const PSEUDO: Record<string, string> = {
  'AWS::AccountId': EMULATOR_ACCOUNT,
  'AWS::Region': EMULATOR_REGION,
  'AWS::Partition': 'aws',
  'AWS::URLSuffix': 'amazonaws.com',
};

class Ctx {
  constructor(readonly keys: ReadonlySet<string>) {}

  str(v: unknown, where: string): string {
    if (typeof v === 'string') return v;
    if (isObj(v) && Object.keys(v).length === 1) {
      if ('Ref' in v && typeof v.Ref === 'string') {
        if (v.Ref in PSEUDO) return PSEUDO[v.Ref];
        if (this.keys.has(v.Ref)) return keyToken(v.Ref, 'Id');
        throw new MapperError(`${where}: Ref ${v.Ref} is not mapped`);
      }
      if ('Fn::GetAtt' in v) {
        const g = v['Fn::GetAtt'];
        const [id, attr] = Array.isArray(g) ? g : typeof g === 'string' ? g.split('.') : [];
        if (this.keys.has(id) && (attr === 'Arn' || attr === 'KeyId')) return keyToken(id, attr === 'Arn' ? 'Arn' : 'Id');
        throw new MapperError(`${where}: Fn::GetAtt ${JSON.stringify(g)} is not mapped`);
      }
      if ('Fn::Sub' in v) {
        const s = v['Fn::Sub'];
        if (typeof s !== 'string') throw new MapperError(`${where}: Fn::Sub with a variable map is not mapped`);
        return s.replace(/\$\{([^}]+)\}/g, (_m, name: string) => {
          if (name in PSEUDO) return PSEUDO[name];
          throw new MapperError(`${where}: Fn::Sub variable ${name} is not mapped`);
        });
      }
    }
    throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
  }

  bool(v: unknown, where: string): boolean {
    if (typeof v === 'boolean') return v;
    if (v === 'true' || v === 'false') return v === 'true';
    throw new MapperError(`${where}: not a boolean: ${JSON.stringify(v)}`);
  }

  list(v: unknown, where: string): any[] {
    if (Array.isArray(v)) return v;
    throw new MapperError(`${where}: not a list`);
  }

  obj(v: unknown, where: string): Record<string, any> {
    if (isObj(v)) return v;
    throw new MapperError(`${where}: not an object`);
  }

  /** JSON 型（オブジェクトか文字列）。オブジェクトは CloudFormation と同じく JSON 文字列にして送る。 */
  json(v: unknown, where: string): string {
    if (typeof v === 'string') return v;
    if (isObj(v)) {
      if (Object.keys(v).some((k) => k.startsWith('Fn::') || k === 'Ref')) throw new MapperError(`${where}: intrinsic function is not mapped`);
      return JSON.stringify(v);
    }
    throw new MapperError(`${where}: not a JSON object or string`);
  }

  tags(v: unknown, where: string): { Key: string; Value: string }[] {
    return this.list(v, where).map((t, i) => {
      const o = this.obj(t, `${where}[${i}]`);
      only(o, ['Key', 'Value'], `${where}[${i}]`);
      // Value は CloudFormation では必須ではない（ECR の Tag.Value も省略可）。書かれていないものは足さない。
      const out: any = { Key: this.str(o.Key, `${where}[${i}].Key`) };
      if (o.Value !== undefined) out.Value = this.str(o.Value, `${where}[${i}].Value`);
      return out;
    });
  }

  exclusionFilters(v: unknown, where: string): { filterType: string; filter: string }[] {
    return this.list(v, where).map((f, i) => {
      const w = `${where}[${i}]`;
      const o = this.obj(f, w);
      only(o, ['ImageTagMutabilityExclusionFilterType', 'ImageTagMutabilityExclusionFilterValue'], w);
      const out: any = {};
      if (o.ImageTagMutabilityExclusionFilterType !== undefined) out.filterType = this.str(o.ImageTagMutabilityExclusionFilterType, `${w}.ImageTagMutabilityExclusionFilterType`);
      if (o.ImageTagMutabilityExclusionFilterValue !== undefined) out.filter = this.str(o.ImageTagMutabilityExclusionFilterValue, `${w}.ImageTagMutabilityExclusionFilterValue`);
      return out;
    });
  }

  encryption(v: unknown, where: string): { encryptionType?: string; kmsKey?: string } {
    const o = this.obj(v, where);
    only(o, ['EncryptionType', 'KmsKey'], where);
    const out: any = {};
    if (o.EncryptionType !== undefined) out.encryptionType = this.str(o.EncryptionType, `${where}.EncryptionType`);
    if (o.KmsKey !== undefined) out.kmsKey = this.str(o.KmsKey, `${where}.KmsKey`);
    return out;
  }
}

export interface RepositoryInput {
  /** CreateRepository の入力（repositoryName は省略時 call() が作る）。 */
  create: Record<string, unknown>;
  lifecycle?: { lifecyclePolicyText: string; registryId?: string };
  policyText?: string;
}

export function mapRepository(props: unknown, ctx = new Ctx(new Set())): RepositoryInput {
  const p = ctx.obj(props ?? {}, 'Properties');
  only(p, ['RepositoryName', 'EmptyOnDelete', 'LifecyclePolicy', 'RepositoryPolicyText', 'Tags', 'ImageTagMutability',
    'ImageTagMutabilityExclusionFilters', 'ImageScanningConfiguration', 'EncryptionConfiguration'], 'Repository');
  if (p.EmptyOnDelete !== undefined) ctx.bool(p.EmptyOnDelete, 'EmptyOnDelete');
  const create: Record<string, unknown> = {};
  if (p.RepositoryName !== undefined) create.repositoryName = ctx.str(p.RepositoryName, 'RepositoryName');
  if (p.Tags !== undefined) create.tags = ctx.tags(p.Tags, 'Tags');
  if (p.ImageTagMutability !== undefined) create.imageTagMutability = ctx.str(p.ImageTagMutability, 'ImageTagMutability');
  if (p.ImageTagMutabilityExclusionFilters !== undefined) {
    create.imageTagMutabilityExclusionFilters = ctx.exclusionFilters(p.ImageTagMutabilityExclusionFilters, 'ImageTagMutabilityExclusionFilters');
  }
  if (p.ImageScanningConfiguration !== undefined) {
    const s = ctx.obj(p.ImageScanningConfiguration, 'ImageScanningConfiguration');
    only(s, ['ScanOnPush'], 'ImageScanningConfiguration');
    create.imageScanningConfiguration = s.ScanOnPush === undefined ? {} : { scanOnPush: ctx.bool(s.ScanOnPush, 'ImageScanningConfiguration.ScanOnPush') };
  }
  if (p.EncryptionConfiguration !== undefined) create.encryptionConfiguration = ctx.encryption(p.EncryptionConfiguration, 'EncryptionConfiguration');
  const out: RepositoryInput = { create };
  if (p.LifecyclePolicy !== undefined) {
    const l = ctx.obj(p.LifecyclePolicy, 'LifecyclePolicy');
    only(l, ['LifecyclePolicyText', 'RegistryId'], 'LifecyclePolicy');
    // LifecyclePolicyText が無い LifecyclePolicy は CloudFormation が PutLifecyclePolicy を呼ばない（呼びようが無い）
    if (l.LifecyclePolicyText !== undefined) {
      out.lifecycle = { lifecyclePolicyText: ctx.str(l.LifecyclePolicyText, 'LifecyclePolicy.LifecyclePolicyText') };
      if (l.RegistryId !== undefined) out.lifecycle.registryId = ctx.str(l.RegistryId, 'LifecyclePolicy.RegistryId');
    } else if (l.RegistryId !== undefined) {
      throw new MapperError('LifecyclePolicy.RegistryId without LifecyclePolicyText is not mapped');
    }
  }
  if (p.RepositoryPolicyText !== undefined) out.policyText = ctx.json(p.RepositoryPolicyText, 'RepositoryPolicyText');
  return out;
}

export function mapCreationTemplate(props: unknown, ctx = new Ctx(new Set())): Record<string, unknown> {
  const p = ctx.obj(props ?? {}, 'Properties');
  only(p, ['Prefix', 'Description', 'ImageTagMutability', 'ImageTagMutabilityExclusionFilters', 'RepositoryPolicy',
    'LifecyclePolicy', 'EncryptionConfiguration', 'ResourceTags', 'AppliedFor', 'CustomRoleArn'], 'RepositoryCreationTemplate');
  const out: Record<string, unknown> = {};
  if (p.Prefix !== undefined) out.prefix = ctx.str(p.Prefix, 'Prefix');
  if (p.Description !== undefined) out.description = ctx.str(p.Description, 'Description');
  if (p.ImageTagMutability !== undefined) out.imageTagMutability = ctx.str(p.ImageTagMutability, 'ImageTagMutability');
  if (p.ImageTagMutabilityExclusionFilters !== undefined) {
    out.imageTagMutabilityExclusionFilters = ctx.exclusionFilters(p.ImageTagMutabilityExclusionFilters, 'ImageTagMutabilityExclusionFilters');
  }
  if (p.RepositoryPolicy !== undefined) out.repositoryPolicy = ctx.str(p.RepositoryPolicy, 'RepositoryPolicy');
  if (p.LifecyclePolicy !== undefined) out.lifecyclePolicy = ctx.str(p.LifecyclePolicy, 'LifecyclePolicy');
  if (p.EncryptionConfiguration !== undefined) out.encryptionConfiguration = ctx.encryption(p.EncryptionConfiguration, 'EncryptionConfiguration');
  if (p.ResourceTags !== undefined) out.resourceTags = ctx.tags(p.ResourceTags, 'ResourceTags');
  if (p.AppliedFor !== undefined) out.appliedFor = ctx.list(p.AppliedFor, 'AppliedFor').map((a, i) => ctx.str(a, `AppliedFor[${i}]`));
  if (p.CustomRoleArn !== undefined) out.customRoleArn = ctx.str(p.CustomRoleArn, 'CustomRoleArn');
  return out;
}

export function mapReplication(props: unknown, ctx = new Ctx(new Set())): Record<string, unknown> {
  const p = ctx.obj(props ?? {}, 'Properties');
  only(p, ['ReplicationConfiguration'], 'ReplicationConfiguration resource');
  const rc = ctx.obj(p.ReplicationConfiguration, 'ReplicationConfiguration');
  only(rc, ['Rules'], 'ReplicationConfiguration');
  const rules = ctx.list(rc.Rules, 'ReplicationConfiguration.Rules').map((r, i) => {
    const w = `Rules[${i}]`;
    const o = ctx.obj(r, w);
    only(o, ['Destinations', 'RepositoryFilters', 'DeleteReplication'], w);
    const out: Record<string, unknown> = {};
    if (o.Destinations !== undefined) {
      out.destinations = ctx.list(o.Destinations, `${w}.Destinations`).map((d, j) => {
        const dw = `${w}.Destinations[${j}]`;
        const dd = ctx.obj(d, dw);
        only(dd, ['Region', 'RegistryId'], dw);
        const x: Record<string, string> = {};
        if (dd.Region !== undefined) x.region = ctx.str(dd.Region, `${dw}.Region`);
        if (dd.RegistryId !== undefined) x.registryId = ctx.str(dd.RegistryId, `${dw}.RegistryId`);
        return x;
      });
    }
    if (o.RepositoryFilters !== undefined) {
      out.repositoryFilters = ctx.list(o.RepositoryFilters, `${w}.RepositoryFilters`).map((f, j) => {
        const fw = `${w}.RepositoryFilters[${j}]`;
        const ff = ctx.obj(f, fw);
        only(ff, ['Filter', 'FilterType'], fw);
        const x: Record<string, string> = {};
        if (ff.Filter !== undefined) x.filter = ctx.str(ff.Filter, `${fw}.Filter`);
        if (ff.FilterType !== undefined) x.filterType = ctx.str(ff.FilterType, `${fw}.FilterType`);
        return x;
      });
    }
    if (o.DeleteReplication !== undefined) {
      const dr = ctx.obj(o.DeleteReplication, `${w}.DeleteReplication`);
      only(dr, ['Enabled'], `${w}.DeleteReplication`);
      out.deleteReplication = dr.Enabled === undefined ? {} : { enabled: ctx.bool(dr.Enabled, `${w}.DeleteReplication.Enabled`) };
    }
    return out;
  });
  return { replicationConfiguration: { rules } };
}

export type ResourcePlan =
  | { logicalId: string; type: typeof REPO; input: RepositoryInput }
  | { logicalId: string; type: typeof RCT; input: Record<string, unknown> }
  | { logicalId: string; type: typeof REPL; input: Record<string, unknown> };

export interface Plan {
  /** 前提として作る KMS キー（Properties が空のものだけ）。 */
  keys: string[];
  resources: ResourcePlan[];
}

/** テンプレート -> 呼ぶ順の API 入力。対象 3 タイプと空の KMS キー以外のリソースは MapperError。 */
export function toPlan(template: any): Plan {
  if (!isObj(template) || !isObj(template.Resources)) throw new MapperError('template has no Resources');
  only(template, ['AWSTemplateFormatVersion', 'Description', 'Resources', 'Metadata'], 'template');
  const entries = Object.entries<any>(template.Resources).sort(([a], [b]) => a.localeCompare(b));
  const keys: string[] = [];
  for (const [id, res] of entries) {
    if (res?.Type !== KEY) continue;
    only(res, ['Type', 'Properties', 'DeletionPolicy', 'UpdateReplacePolicy'], id);
    // PendingWindowInDays は削除時にだけ効く（後片付けは常に 7 日で ScheduleKeyDeletion）。それ以外のキー設定は写さない。
    if (res.Properties !== undefined && (!isObj(res.Properties) || Object.keys(res.Properties).some((k) => k !== 'PendingWindowInDays'))) {
      throw new MapperError(`${id}: only an AWS::KMS::Key without properties (PendingWindowInDays aside) is mapped`);
    }
    keys.push(id);
  }
  const ctx = new Ctx(new Set(keys));
  const resources: ResourcePlan[] = [];
  for (const [id, res] of entries) {
    if (res?.Type === KEY) continue;
    if (!isObj(res)) throw new MapperError(`${id}: not an object`);
    only(res, ['Type', 'Properties', 'DeletionPolicy', 'UpdateReplacePolicy', 'DependsOn', 'Metadata'], id);
    if (res.Type === REPO) resources.push({ logicalId: id, type: REPO, input: mapRepository(res.Properties, ctx) });
    else if (res.Type === RCT) resources.push({ logicalId: id, type: RCT, input: mapCreationTemplate(res.Properties, ctx) });
    else if (res.Type === REPL) resources.push({ logicalId: id, type: REPL, input: mapReplication(res.Properties, ctx) });
    else throw new MapperError(`${id}: resource type ${res.Type} is not mapped`);
  }
  if (!resources.length) throw new MapperError('no ECR resource in the template');
  if (resources.filter((r) => r.type === REPL).length > 1) throw new MapperError('more than one AWS::ECR::ReplicationConfiguration (a registry has one)');
  return { keys, resources };
}

// ---------------------------------------------------------------- round trip helpers

const parseJson = (s: unknown): unknown => {
  if (typeof s !== 'string') return s;
  try { return JSON.parse(s); } catch { return s; }
};

/** CreateRepository の入力のうち DescribeRepositories で戻る部分（名前とタグは別に見る）。 */
export function repositoryView(create: Record<string, unknown>): Record<string, unknown> {
  const { repositoryName: _n, tags: _t, ...rest } = create;
  return rest;
}

// ---------------------------------------------------------------- emulator call

interface Clients { ecr: ECRClient; kms: KMSClient }
const clientCache = new WeakMap<EmulatorConnection, Clients>();
function clients(conn: EmulatorConnection): Clients {
  let c = clientCache.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { ecr: new ECRClient(clientConfig(conn)), kms: new KMSClient(clientConfig(conn)) };
    localOnly(c.ecr, host);
    localOnly(c.kms, host);
    clientCache.set(conn, c);
  }
  return c;
}

function substitute<T>(v: T, tokens: Record<string, string>): T {
  let s = JSON.stringify(v);
  for (const [k, x] of Object.entries(tokens)) s = s.split(k).join(x);
  return JSON.parse(s);
}

class Rejected extends Error {
  constructor(readonly outcome: EmulatorOutcome) { super(outcome.errorMessage); }
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let plan: Plan;
  try {
    plan = toPlan(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { ecr, kms } = clients(conn);
  const cleanup: (() => Promise<unknown>)[] = [];
  const mismatches: string[] = [];
  /** サービスが答えた拒否は rejected、それ以外（接続・前提リソース・読み戻し）は inconclusive。 */
  const send = async (stage: string, cmd: any, setup = false): Promise<any> => {
    try {
      return await ecr.send(cmd);
    } catch (e) {
      const se = serviceError(e);
      if (!se || setup) throw new Rejected({ outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String((e as Error)?.message ?? e) });
      if (se.status === 501 || se.code === 'NotImplemented') throw new Rejected({ outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message });
      throw new Rejected({ outcome: 'rejected', stage, errorCode: se.code, errorMessage: se.message });
    }
  };
  const read = async (stage: string, cmd: any): Promise<any> => {
    try {
      return await ecr.send(cmd);
    } catch (e) {
      const se = serviceError(e);
      throw new Rejected({ outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String((e as Error)?.message ?? e) });
    }
  };
  try {
    const tokens: Record<string, string> = {};
    for (const id of plan.keys) {
      let key: any;
      try {
        key = (await kms.send(new CreateKeyCommand({}))).KeyMetadata;
      } catch (e) {
        const se = serviceError(e);
        return { outcome: 'inconclusive', stage: `CreateKey ${id}`, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e) };
      }
      tokens[keyToken(id, 'Id')] = key.KeyId;
      tokens[keyToken(id, 'Arn')] = key.Arn;
      cleanup.push(() => kms.send(new ScheduleKeyDeletionCommand({ KeyId: key.KeyId, PendingWindowInDays: 7 })));
    }
    for (const r of substitute(plan.resources, tokens)) {
      if (r.type === REPO) {
        const create = { ...r.input.create };
        create.repositoryName ??= `pfr-${randomBytes(6).toString('hex')}`;
        const name = String(create.repositoryName);
        const got = await send(`CreateRepository ${r.logicalId}`, new CreateRepositoryCommand(create as any));
        cleanup.push(() => ecr.send(new DeleteRepositoryCommand({ repositoryName: name, force: true })));
        const arn = got.repository?.repositoryArn;
        if (r.input.lifecycle) {
          await send(`PutLifecyclePolicy ${r.logicalId}`, new PutLifecyclePolicyCommand({ repositoryName: name, ...r.input.lifecycle }));
        }
        if (r.input.policyText !== undefined) {
          await send(`SetRepositoryPolicy ${r.logicalId}`, new SetRepositoryPolicyCommand({ repositoryName: name, policyText: r.input.policyText }));
        }
        const d = await read('DescribeRepositories', new DescribeRepositoriesCommand({ repositoryNames: [name] }));
        mismatches.push(...subsetMismatches(canonicalJson(repositoryView(create)), canonicalJson(d.repositories?.[0] ?? {}), `${r.logicalId}.`));
        if (r.input.lifecycle) {
          const l = await read('GetLifecyclePolicy', new GetLifecyclePolicyCommand({ repositoryName: name }));
          mismatches.push(...subsetMismatches(parseJson(r.input.lifecycle.lifecyclePolicyText), parseJson(l.lifecyclePolicyText), `${r.logicalId}.lifecyclePolicyText.`));
        }
        if (r.input.policyText !== undefined) {
          const g = await read('GetRepositoryPolicy', new GetRepositoryPolicyCommand({ repositoryName: name }));
          mismatches.push(...subsetMismatches(parseJson(r.input.policyText), parseJson(g.policyText), `${r.logicalId}.policyText.`));
        }
        if (Array.isArray(create.tags) && create.tags.length && arn) {
          const t = await read('ListTagsForResource', new ListTagsForResourceCommand({ resourceArn: arn }));
          const byKey = Object.fromEntries((t.tags ?? []).map((x: any) => [x.Key, x.Value ?? '']));
          for (const tag of create.tags as any[]) {
            if (byKey[tag.Key] !== (tag.Value ?? '')) mismatches.push(`${r.logicalId}.tags.${tag.Key}: ${JSON.stringify(tag.Value)} != ${JSON.stringify(byKey[tag.Key])}`);
          }
        }
      } else if (r.type === RCT) {
        await send(`CreateRepositoryCreationTemplate ${r.logicalId}`, new CreateRepositoryCreationTemplateCommand(r.input as any));
        const prefix = String(r.input.prefix);
        cleanup.push(() => ecr.send(new DeleteRepositoryCreationTemplateCommand({ prefix })));
        const d = await read('DescribeRepositoryCreationTemplates', new DescribeRepositoryCreationTemplatesCommand({ prefixes: [prefix] }));
        const got = d.repositoryCreationTemplates?.[0] ?? {};
        const { lifecyclePolicy, repositoryPolicy, appliedFor, ...rest } = r.input as any;
        mismatches.push(...subsetMismatches(canonicalJson(rest), canonicalJson(got), `${r.logicalId}.`));
        if (lifecyclePolicy !== undefined) mismatches.push(...subsetMismatches(parseJson(lifecyclePolicy), parseJson(got.lifecyclePolicy), `${r.logicalId}.lifecyclePolicy.`));
        if (repositoryPolicy !== undefined) mismatches.push(...subsetMismatches(parseJson(repositoryPolicy), parseJson(got.repositoryPolicy), `${r.logicalId}.repositoryPolicy.`));
        // appliedFor は集合（CloudFormation のスキーマも insertionOrder: false）
        if (appliedFor !== undefined) {
          const a = [...new Set<string>(appliedFor)].sort();
          const b = [...new Set<string>(got.appliedFor ?? [])].sort();
          if (JSON.stringify(a) !== JSON.stringify(b)) mismatches.push(`${r.logicalId}.appliedFor: ${JSON.stringify(a)} != ${JSON.stringify(b)}`);
        }
      } else {
        await send(`PutReplicationConfiguration ${r.logicalId}`, new PutReplicationConfigurationCommand(r.input as any));
        cleanup.push(() => ecr.send(new PutReplicationConfigurationCommand({ replicationConfiguration: { rules: [] } })));
        const d = await read('DescribeRegistry', new DescribeRegistryCommand({}));
        mismatches.push(...subsetMismatches(canonicalJson(r.input.replicationConfiguration), canonicalJson(d.replicationConfiguration ?? {}), `${r.logicalId}.`));
      }
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } catch (e) {
    if (e instanceof Rejected) return e.outcome;
    throw e;
  } finally {
    for (const c of cleanup.reverse()) await c().catch(() => undefined);
  }
}

// ---------------------------------------------------------------- mutants

type Props = Record<string, any>;
type Gen = Iterable<readonly [string, Props]>;

/** テンプレートの対象リソース（最初の 1 つ）。 */
export function targetOf(template: any): { id: string; type: string; props: Props } {
  const entries = Object.entries<any>(template?.Resources ?? {}).sort(([a], [b]) => a.localeCompare(b));
  for (const [id, res] of entries) {
    if ([REPO, RCT, REPL].includes(res?.Type)) return { id, type: res.Type, props: isObj(res.Properties) ? res.Properties : {} };
  }
  throw new MapperError('no ECR resource in the template');
}

function withProps(template: any, props: Props, extra: Record<string, unknown> = {}): any {
  const t = clone(template);
  const { id } = targetOf(t);
  t.Resources[id].Properties = clone(props);
  for (const [k, v] of Object.entries(extra)) t.Resources[k] = clone(v);
  return t;
}

const MUTABILITY = ['MUTABLE', 'IMMUTABLE', 'MUTABLE_WITH_EXCLUSION', 'IMMUTABLE_WITH_EXCLUSION', 'mutable', 'IMMUTABLE_WITH_EXCLUSIONS'];
const FILTER_VALUES = ['dev*', '*', '**', 'dev', 'a*b*c', 'a*b*c*d', '', 'DEV*', 'dev/*', 'dev_.-*', 'x'.repeat(127) + '*', 'x'.repeat(128) + '*', 'release-?'];
const filter = (value: string, type = 'WILDCARD') => ({ ImageTagMutabilityExclusionFilterType: type, ImageTagMutabilityExclusionFilterValue: value });
const KEY_ID = '11111111-2222-3333-4444-555555555555';
const KMS_KEYS: unknown[] = [
  undefined,
  { 'Fn::GetAtt': ['PfKey', 'Arn'] },
  { Ref: 'PfKey' },
  'alias/aws/ecr',
  { 'Fn::Sub': `arn:aws:kms:eu-west-1:\${AWS::AccountId}:key/${KEY_ID}` },
  '',
];
const ENC_TYPES = ['AES256', 'KMS', 'KMS_DSSE', 'aes256', 'SSE_S3'];
const PF_KEY = { PfKey: { Type: KEY } };

function encryptionVariants(): [Record<string, unknown>, Record<string, unknown>][] {
  const out: [Record<string, unknown>, Record<string, unknown>][] = [];
  for (const t of ENC_TYPES) {
    for (const k of KMS_KEYS) {
      const enc: Record<string, unknown> = { EncryptionType: t };
      if (k !== undefined) enc.KmsKey = k;
      const usesKey = JSON.stringify(k ?? '').includes('PfKey');
      out.push([enc, usesKey ? PF_KEY : {}]);
    }
  }
  out.push([{}, {}], [{ KmsKey: { 'Fn::GetAtt': ['PfKey', 'Arn'] } }, PF_KEY]);
  return out;
}

function* gMutability(base: Props): Gen {
  const filterSets: (unknown[] | undefined)[] = [undefined, [], [filter('dev*')], [filter('dev*'), filter('rel*')],
    Array.from({ length: 5 }, (_, i) => filter(`p${i}*`)), Array.from({ length: 6 }, (_, i) => filter(`p${i}*`)),
    [filter('dev*'), filter('dev*')]];
  for (const m of [undefined, ...MUTABILITY]) {
    for (const fs of filterSets) {
      const w = clone(base);
      delete w.ImageTagMutability; delete w.ImageTagMutabilityExclusionFilters;
      if (m !== undefined) w.ImageTagMutability = m;
      if (fs !== undefined) w.ImageTagMutabilityExclusionFilters = clone(fs);
      yield ['mutability-combo', w];
    }
  }
  for (const m of ['MUTABLE_WITH_EXCLUSION', 'IMMUTABLE_WITH_EXCLUSION']) {
    for (const v of FILTER_VALUES) { const w = clone(base); w.ImageTagMutability = m; w.ImageTagMutabilityExclusionFilters = [filter(v)]; yield ['filter-value', w]; }
    for (const t of ['wildcard', 'PREFIX', '']) { const w = clone(base); w.ImageTagMutability = m; w.ImageTagMutabilityExclusionFilters = [filter('dev*', t)]; yield ['filter-type', w]; }
    { const w = clone(base); w.ImageTagMutability = m; w.ImageTagMutabilityExclusionFilters = [{ ImageTagMutabilityExclusionFilterType: 'WILDCARD' }]; yield ['filter-omission', w]; }
    { const w = clone(base); w.ImageTagMutability = m; w.ImageTagMutabilityExclusionFilters = [{ ImageTagMutabilityExclusionFilterValue: 'dev*' }]; yield ['filter-omission', w]; }
  }
}

function* gEncryption(base: Props): Generator<readonly [string, Props, Record<string, unknown>]> {
  for (const [enc, extra] of encryptionVariants()) { const w = clone(base); w.EncryptionConfiguration = enc; yield ['encryption', w, extra]; }
  { const w = clone(base); delete w.EncryptionConfiguration; yield ['omission', w, {}]; }
}

const TAG_SETS: unknown[] = [
  [], [{ Key: 'a', Value: 'b' }], [{ Key: 'a', Value: 'b' }, { Key: 'a', Value: 'c' }], [{ Key: 'aws:x', Value: 'b' }],
  [{ Key: 'a', Value: '' }], [{ Key: '', Value: 'b' }], [{ Key: 'k'.repeat(128), Value: 'v'.repeat(256) }], [{ Key: 'k'.repeat(129), Value: 'v' }],
  [{ Key: 'k', Value: 'v'.repeat(257) }], Array.from({ length: 50 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })),
  Array.from({ length: 51 }, (_, i) => ({ Key: `k${i}`, Value: 'v' })), [{ Key: 'a' }],
];

// ---- lifecycle policy text

const lifecycleRules = (doc: any): any[] => (isObj(doc) && Array.isArray(doc.rules) ? doc.rules : []);
const LC_RULE = (priority: number, selection: Record<string, unknown>, action: Record<string, unknown> = { type: 'expire' }) => ({ rulePriority: priority, selection, action });
const SINCE = (n: number, extra: Record<string, unknown> = {}) => ({ tagStatus: 'untagged', countType: 'sinceImagePushed', countUnit: 'days', countNumber: n, ...extra });
const COUNT = (n: number, extra: Record<string, unknown> = {}) => ({ tagStatus: 'untagged', countType: 'imageCountMoreThan', countNumber: n, ...extra });

function* gLifecycleDoc(doc: any): Generator<readonly [string, unknown]> {
  const rs = lifecycleRules(doc);
  // 1 ルールの各項目の値を置き換える・外す
  for (const [i, r] of rs.entries()) {
    if (!isObj(r)) continue;
    for (const k of Object.keys(r)) { const d = clone(doc); delete d.rules[i][k]; yield ['lc-omission', d]; }
    for (const v of [-1, 0, 1, 2, 999, 1000, 1001, '1', 1.5]) { const d = clone(doc); d.rules[i].rulePriority = v; yield ['lc-priority', d]; }
    for (const v of ['', 'x'.repeat(256), 'x'.repeat(257), 'x'.repeat(1024)]) { const d = clone(doc); d.rules[i].description = v; yield ['lc-description', d]; }
    { const d = clone(doc); d.rules[i].extra = 1; yield ['lc-unknown-key', d]; }
    if (isObj(r.selection)) {
      for (const k of Object.keys(r.selection)) { const d = clone(doc); delete d.rules[i].selection[k]; yield ['lc-omission', d]; }
      for (const v of ['tagged', 'untagged', 'any', 'TAGGED', 'Any', 'all', '']) { const d = clone(doc); d.rules[i].selection.tagStatus = v; yield ['lc-tag-status', d]; }
      for (const v of ['imageCountMoreThan', 'sinceImagePushed', 'sinceImagePulled', 'sinceImageTransitioned', 'IMAGE_COUNT_MORE_THAN', 'x']) {
        const d = clone(doc); d.rules[i].selection.countType = v; yield ['lc-count-type', d];
      }
      for (const v of ['days', 'DAYS', 'hours', 'day', '']) { const d = clone(doc); d.rules[i].selection.countUnit = v; yield ['lc-count-unit', d]; }
      for (const v of [-1, 0, 1, 2, 89, 90, 91, 1000, 1.5, '1', 2147483647, 2147483648]) { const d = clone(doc); d.rules[i].selection.countNumber = v; yield ['lc-count-number', d]; }
      for (const v of ['standard', 'archive', 'ARCHIVE', 'glacier']) { const d = clone(doc); d.rules[i].selection.storageClass = v; yield ['lc-storage-class', d]; }
      for (const v of [[], ['v'], ['v', 'w'], [''], ['V'], Array.from({ length: 100 }, (_, j) => `p${j}`), Array.from({ length: 101 }, (_, j) => `p${j}`)]) {
        const d = clone(doc); d.rules[i].selection.tagPrefixList = v; yield ['lc-tag-prefix', d];
      }
      for (const v of [[], ['*'], ['v*'], ['a*b*c*d*'], ['a*b*c*d*e*'], ['v'], [''], ['v*', 'w*'], Array.from({ length: 100 }, (_, j) => `p${j}*`), Array.from({ length: 101 }, (_, j) => `p${j}*`)]) {
        const d = clone(doc); d.rules[i].selection.tagPatternList = v; yield ['lc-tag-pattern', d];
      }
      { const d = clone(doc); d.rules[i].selection.extra = 1; yield ['lc-unknown-key', d]; }
    }
    if (isObj(r.action)) {
      for (const v of ['expire', 'transition', 'EXPIRE', 'delete', '']) { const d = clone(doc); d.rules[i].action.type = v; yield ['lc-action', d]; }
      for (const v of ['archive', 'standard', 'ARCHIVE', 'glacier']) {
        for (const t of ['expire', 'transition']) { const d = clone(doc); d.rules[i].action = { type: t, targetStorageClass: v }; yield ['lc-action', d]; }
      }
      { const d = clone(doc); d.rules[i].action.extra = 1; yield ['lc-unknown-key', d]; }
    }
  }
  // ルールの数と並び
  if (rs.length) {
    { const d = clone(doc); d.rules.push(clone(rs[0])); yield ['lc-duplication', d]; }
    { const d = clone(doc); const r = clone(rs[0]); r.rulePriority = Math.max(...rs.map((x: any) => Number(x?.rulePriority) || 0)) + 1; d.rules.push(r); yield ['lc-duplication', d]; }
    if (rs.length > 1) { const d = clone(doc); d.rules.reverse(); yield ['lc-order', d]; }
  }
  { const d = isObj(doc) ? clone(doc) : {}; d.rules = []; yield ['lc-empty', d]; }
  for (const n of [49, 50, 51]) yield ['lc-rule-count', { rules: Array.from({ length: n }, (_, i) => LC_RULE(i + 1, SINCE(30, { tagStatus: 'tagged', tagPrefixList: [`p${i}`] }))) }];
  if (isObj(doc)) { const d = clone(doc); d.extra = 1; yield ['lc-unknown-key', d]; }
}

function* gLifecycleCombos(): Generator<readonly [string, unknown]> {
  // countType x countUnit x countNumber（storageClass つき）
  for (const ct of ['imageCountMoreThan', 'sinceImagePushed', 'sinceImagePulled', 'sinceImageTransitioned']) {
    for (const unit of [undefined, 'days']) {
      for (const n of [0, 1, 89, 90]) {
        for (const sc of [undefined, 'archive']) {
          const sel: Record<string, unknown> = { tagStatus: 'any', countType: ct, countNumber: n };
          if (unit !== undefined) sel.countUnit = unit;
          if (sc !== undefined) sel.storageClass = sc;
          yield ['lc-count-combo', { rules: [LC_RULE(1, sel)] }];
        }
      }
    }
  }
  // tagStatus x prefix/pattern
  for (const ts of ['tagged', 'untagged', 'any']) {
    for (const lists of [{}, { tagPrefixList: ['v'] }, { tagPatternList: ['v*'] }, { tagPrefixList: ['v'], tagPatternList: ['v*'] }, { tagPrefixList: [] }, { tagPatternList: [] }]) {
      yield ['lc-tag-combo', { rules: [LC_RULE(1, { ...SINCE(30), tagStatus: ts, ...lists })] }];
    }
  }
  // action x storage class
  for (const a of [{ type: 'expire' }, { type: 'transition', targetStorageClass: 'archive' }, { type: 'transition' }, { type: 'expire', targetStorageClass: 'archive' }]) {
    for (const sel of [SINCE(30), COUNT(5), SINCE(90, { storageClass: 'archive', countType: 'sinceImageTransitioned' }), SINCE(30, { countType: 'sinceImagePulled' })]) {
      yield ['lc-action-combo', { rules: [LC_RULE(1, sel, a)] }];
    }
  }
  // any ルールの位置と数（ストレージクラスごと）
  const any = (p: number, extra: Record<string, unknown> = {}) => LC_RULE(p, SINCE(30, { tagStatus: 'any', ...extra }));
  const tagged = (p: number) => LC_RULE(p, SINCE(30, { tagStatus: 'tagged', tagPrefixList: ['v'] }));
  const anyArchive = (p: number) => LC_RULE(p, { tagStatus: 'any', storageClass: 'archive', countType: 'sinceImageTransitioned', countUnit: 'days', countNumber: 90 });
  for (const rules of [[any(1), tagged(2)], [tagged(1), any(2)], [any(1), any(2)], [tagged(1), any(2), anyArchive(3)], [anyArchive(1), tagged(2), any(3)],
    [tagged(1), anyArchive(2), any(3)], [anyArchive(1), anyArchive(2)], [tagged(1), tagged(1)], [tagged(2), any(1)]]) {
    yield ['lc-priority-combo', { rules }];
  }
  for (const text of ['', '{}', '[]', 'null', '{"rules":{}}', '{"rules":null}', 'not json']) yield ['lc-text', text];
}

function* gLifecycle(base: Props): Gen {
  const text = base?.LifecyclePolicy?.LifecyclePolicyText;
  if (typeof text !== 'string') return;
  let doc: any;
  try { doc = JSON.parse(text); } catch { return; }
  const put = (d: unknown): Props => {
    const w = clone(base); w.LifecyclePolicy.LifecyclePolicyText = typeof d === 'string' ? d : JSON.stringify(d); return w;
  };
  for (const [kind, d] of gLifecycleDoc(doc)) yield [kind, put(d)];
  for (const [kind, d] of gLifecycleCombos()) yield [kind, put(d)];
  { const w = clone(base); w.LifecyclePolicy.RegistryId = { Ref: 'AWS::AccountId' }; yield ['lc-registry', w]; }
  { const w = clone(base); w.LifecyclePolicy.RegistryId = '111122223333'; yield ['lc-registry', w]; }
}

function* gRepository(ruleId: string, base: Props): Generator<readonly [string, Props, Record<string, unknown>]> {
  for (const k of Object.keys(base)) { const w = clone(base); delete w[k]; yield ['omission', w, {}]; }
  for (const [k, w] of gLifecycle(base)) yield [k, w, {}];
  const lifecycleRule = /^pf-ecr-lifecycle-/.test(ruleId);
  if (lifecycleRule) return; // ライフサイクルのルールにはポリシー以外の変異を混ぜない（上限 200 を食い合う）
  for (const [k, w] of gMutability(base)) yield [k, w, {}];
  yield* gEncryption(base);
  for (const v of [true, false, 'true']) { const w = clone(base); w.ImageScanningConfiguration = { ScanOnPush: v }; yield ['scanning', w, {}]; }
  { const w = clone(base); w.ImageScanningConfiguration = {}; yield ['scanning', w, {}]; }
  for (const t of TAG_SETS) { const w = clone(base); w.Tags = clone(t); yield ['tags', w, {}]; }
  for (const n of ['a', 'ab', 'A-repo', 'repo/sub', 'repo//sub', '-repo', 'repo-', 'r'.repeat(256), 'r'.repeat(257), 'repo_.-x', 'repo__x', 'repo___x']) {
    const w = clone(base); w.RepositoryName = n; yield ['repository-name', w, {}];
  }
  const policies: unknown[] = [
    { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: 'ecr:BatchGetImage' }] },
    { Version: '2012-10-17', Statement: [] },
    { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: 's3:GetObject' }] },
    { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'ecr:BatchGetImage' }] },
    { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: 'ecr:BatchGetImage', Resource: '*' }] },
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"ecr:*"}]}',
    'not json',
  ];
  for (const p of policies) {
    const w = clone(base); w.RepositoryPolicyText = clone(p); yield ['repository-policy', w, {}];
  }
}

function* gCreationTemplate(base: Props): Generator<readonly [string, Props, Record<string, unknown>]> {
  for (const k of Object.keys(base)) { const w = clone(base); delete w[k]; yield ['omission', w, {}]; }
  const values = ['REPLICATION', 'PULL_THROUGH_CACHE', 'CREATE_ON_PUSH', 'CREATE_ON_PULL', 'replication', 'X'];
  const sets: string[][] = [[], ['REPLICATION', 'REPLICATION'], values.slice(0, 3)];
  for (const v of values) sets.push([v], ['PULL_THROUGH_CACHE', v]);
  for (const s of sets) { const w = clone(base); w.AppliedFor = s; yield ['applied-for', w, {}]; }
  for (const p of ['ROOT', 'root', 'a', 'ab', 'a/b', 'a/', 'A', 'a-b', 'a__b', 'a___b', '-a', 'a//b', 'p'.repeat(256), 'p'.repeat(257)]) {
    const w = clone(base); w.Prefix = p; yield ['prefix', w, {}];
  }
  for (const d of ['', 'd'.repeat(256), 'd'.repeat(257)]) { const w = clone(base); w.Description = d; yield ['description', w, {}]; }
  for (const [k, w] of gMutability(base)) yield [k, w, {}];
  yield* gEncryption(base);
  for (const t of TAG_SETS) { const w = clone(base); w.ResourceTags = clone(t); yield ['tags', w, {}]; }
  const lc = (sel: Record<string, unknown>) => JSON.stringify({ rules: [LC_RULE(1, sel)] });
  for (const text of [lc(SINCE(30)), lc(SINCE(0)), lc({ ...SINCE(30), tagStatus: 'tagged' }), lc(COUNT(5, { countUnit: 'days' })), '{"rules":[]}', 'not json']) {
    const w = clone(base); w.LifecyclePolicy = text; yield ['lifecycle', w, {}];
  }
  for (const p of ['{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"ecr:BatchGetImage"}]}', '{"Version":"2012-10-17","Statement":[]}', 'not json']) {
    const w = clone(base); w.RepositoryPolicy = p; yield ['repository-policy', w, {}];
  }
  for (const arn of ['arn:aws:iam::111122223333:role/r', { 'Fn::Sub': 'arn:aws:iam::${AWS::AccountId}:role/r' }, 'not-an-arn']) {
    for (const af of [['PULL_THROUGH_CACHE'], ['CREATE_ON_PUSH']]) { const w = clone(base); w.CustomRoleArn = arn; w.AppliedFor = af; yield ['custom-role', w, {}]; }
  }
}

function* gReplication(base: Props): Generator<readonly [string, Props, Record<string, unknown>]> {
  const self = { Ref: 'AWS::AccountId' };
  const dest = (region: unknown, registryId: unknown = self) => ({ Region: region, RegistryId: registryId });
  const withRules = (rules: unknown[]): Props => ({ ReplicationConfiguration: { Rules: rules } });
  const rs = base?.ReplicationConfiguration?.Rules;
  if (Array.isArray(rs)) {
    for (const [i, r] of rs.entries()) {
      if (!isObj(r)) continue;
      for (const k of Object.keys(r)) { const w = clone(base); delete w.ReplicationConfiguration.Rules[i][k]; yield ['omission', w, {}]; }
    }
  }
  const regions: unknown[] = ['us-west-2', 'us-east-1', { Ref: 'AWS::Region' }, 'eu-west-1', 'cn-north-1', 'us-gov-west-1', 'US-WEST-2', 'xx-east-1', ''];
  const registries: unknown[] = [self, '111122223333', '000000000000', '', 'abc', '12345678901'];
  for (const region of regions) for (const reg of registries) yield ['destination', withRules([{ Destinations: [dest(region, reg)] }]), {}];
  yield ['destination', withRules([{ Destinations: [dest('us-west-2'), dest('us-west-2')] }]), {}];
  yield ['destination', withRules([{ Destinations: [dest('us-west-2')] }, { Destinations: [dest('us-west-2')] }]), {}];
  yield ['destination', withRules([{ Destinations: [dest('us-west-2'), dest('us-east-1')] }]), {}];
  yield ['destination', withRules([{ Destinations: [] }]), {}];
  yield ['destination', withRules([{ Destinations: [{ Region: 'us-west-2' }] }]), {}];
  yield ['destination', withRules([{ Destinations: [{ RegistryId: self }] }]), {}];
  yield ['rules', withRules([]), {}];
  const manyRegions = ['us-west-1', 'us-west-2', 'us-east-2', 'eu-west-1', 'eu-west-2', 'eu-west-3', 'eu-central-1', 'eu-north-1', 'ap-northeast-1', 'ap-northeast-2',
    'ap-northeast-3', 'ap-southeast-1', 'ap-southeast-2', 'ap-south-1', 'sa-east-1', 'ca-central-1', 'eu-south-1', 'af-south-1', 'me-south-1', 'ap-east-1',
    'eu-central-2', 'ap-south-2', 'ap-southeast-3', 'me-central-1', 'il-central-1', 'ap-southeast-4'];
  for (const n of [24, 25, 26]) yield ['destination-count', withRules([{ Destinations: manyRegions.slice(0, n).map((r) => dest(r)) }]), {}];
  for (const n of [10, 11, 25, 26]) yield ['rule-count', withRules(Array.from({ length: n }, (_, i) => ({ Destinations: [dest(manyRegions[i % manyRegions.length])] }))), {}];
  const filt = (f: string, t = 'PREFIX_MATCH') => ({ Filter: f, FilterType: t });
  for (const fs of [[], [filt('a')], [filt('ab')], [filt('')], [filt('UPPER')], [filt('a/b')], [filt('a*')], [filt('f'.repeat(256))], [filt('f'.repeat(257))],
    [filt('ab', 'prefix_match')], [filt('ab', 'WILDCARD')], [filt('ab'), filt('ab')], Array.from({ length: 100 }, (_, i) => filt(`f${i}`)),
    Array.from({ length: 101 }, (_, i) => filt(`f${i}`)), [{ Filter: 'ab' }], [{ FilterType: 'PREFIX_MATCH' }]]) {
    yield ['repository-filter', withRules([{ Destinations: [dest('us-west-2')], RepositoryFilters: fs }]), {}];
  }
  for (const dr of [{ Enabled: true }, { Enabled: false }, {}]) yield ['delete-replication', withRules([{ Destinations: [dest('us-west-2')], DeleteReplication: dr }]), {}];
  yield ['delete-replication', withRules([{ Destinations: [dest('us-west-2', '111122223333')], DeleteReplication: { Enabled: true } }]), {}];
}

// ---------------------------------------------------------------- removal (minimization)

/** プロパティの木から 1 か所ずつ外した候補。LifecyclePolicyText / LifecyclePolicy の JSON 文字列は中まで降りる。 */
function* removals(v: any, at: string[], put: (path: string[], next: any) => any): Generator<readonly [string, any]> {
  if (Array.isArray(v)) {
    if (v.length > 1) for (let i = 0; i < v.length; i++) yield [`remove ${[...at, String(i)].join('.')}`, put(at, v.filter((_, j) => j !== i))];
    for (const [i, x] of v.entries()) yield* removals(x, [...at, String(i)], put);
  } else if (isObj(v)) {
    for (const k of Object.keys(v)) {
      const n = clone(v); delete n[k];
      yield [`remove ${[...at, k].join('.')}`, put(at, n)];
      yield* removals(v[k], [...at, k], put);
    }
  }
}

function setPath(root: any, path: string[], value: any): any {
  if (!path.length) return value;
  const r = clone(root);
  let o = r;
  for (const k of path.slice(0, -1)) o = o[k];
  o[path[path.length - 1]] = value;
  return r;
}

function lifecycleTextPath(props: Props): string[] | undefined {
  if (typeof props?.LifecyclePolicy?.LifecyclePolicyText === 'string') return ['LifecyclePolicy', 'LifecyclePolicyText'];
  if (typeof props?.LifecyclePolicy === 'string') return ['LifecyclePolicy'];
  return undefined;
}

/** 差分表示用: 対象リソースの Properties（ライフサイクルの JSON 文字列は開いて見せる）。 */
export function focusOf(template: any): unknown {
  const { props } = targetOf(template);
  const p = clone(props);
  const lp = lifecycleTextPath(p);
  if (lp) {
    const parsed = parseJson(lp.reduce((o: any, k) => o[k], p));
    if (typeof parsed !== 'string') return setPath(p, lp, parsed);
  }
  return p;
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const RULES = /^pf-ecr-(lifecycle-|encryption-configuration$|image-tag-mutability-filters$|replication-destination$|repository-creation-template-applied-for$|repository-enum$|exclusion-filter-value$|creation-template-kms-key-arn$)/;

export const ecrRepository: ApiFamily = {
  name: 'ecr-repository',
  resourceTypes: [REPO, RCT, REPL, KEY],
  selectRules: (ids) => ids.filter((id) => RULES.test(id)).sort(),
  // 対象ルールの区別は CreateRepository / PutLifecyclePolicy / CreateRepositoryCreationTemplate / PutReplicationConfiguration の
  // 入力でそのまま書ける（ライフサイクルは同じ JSON 文字列をそのまま送る）。
  translationLoss: {},
  knownGaps: KNOWN_GAPS,
  toApiInput: (template) => toPlan(template),
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    yield ['base-pass', pass];
    const p = targetOf(pass);
    const f = targetOf(fail);
    yield ['base-fail', withProps(pass, f.props)];
    const gen = p.type === REPO ? gRepository(ruleId, p.props) : p.type === RCT ? gCreationTemplate(p.props) : gReplication(p.props);
    for (const [kind, props, extra] of gen) yield [kind, withProps(pass, props, extra)];
  },
  *removalCandidates(template): Iterable<Mutant> {
    const { props } = targetOf(template);
    const put = (path: string[], next: any) => withProps(template, setPath(props, path, next));
    yield* removals(props, [], put);
    const lp = lifecycleTextPath(props);
    if (lp) {
      const doc = parseJson(lp.reduce((o: any, k) => o[k], props));
      if (typeof doc !== 'string') {
        yield* removals(doc, [], (path, next) => withProps(template, setPath(props, lp, JSON.stringify(setPath(doc, path, next)))));
      }
    }
  },
  focus: focusOf,
};
