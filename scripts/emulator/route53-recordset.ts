/**
 * emulator-sweep の Route 53 レコードセット ファミリー（AWS::Route53::RecordSet / RecordSetGroup -> ChangeResourceRecordSets CREATE）。
 *
 * CloudFormation のスタックはデプロイしない。テンプレートのホストゾーン（ちょうど 1 つ）をエミュレータに作り、
 * レコードを ChangeResourceRecordSets の CREATE で入れ、ListResourceRecordSets で読み戻し、レコード -> ゾーンの順に消す。
 *   - AWS::Route53::HostedZone       -> CreateHostedZone（VPCs があれば最初の VPC を付けた private ゾーン、残りは
 *                                       AssociateVPCWithHostedZone。HostedZoneConfig.Comment はそのまま）
 *   - AWS::EC2::VPC                  -> CreateVpc（CidrBlock だけ。private ゾーンの VPCId の Ref を解くため）
 *   - AWS::Route53::HealthCheck      -> CreateHealthCheck（HealthCheckConfig は route53-healthcheck ファミリーのマッパー）。
 *                                       HealthCheckId の Ref / Fn::GetAtt [x, HealthCheckId] を返った Id に置き換える
 *   - AWS::Route53::CidrCollection   -> CreateCidrCollection + ChangeCidrCollection PUT。CollectionId の
 *                                       Ref / Fn::GetAtt [x, Id] を返った Id に置き換える
 *   - AWS::Route53::RecordSet        -> 1 リソース = 1 回の ChangeResourceRecordSets（Change 1 つ、Comment は ChangeBatch.Comment）
 *   - AWS::Route53::RecordSetGroup   -> 1 リソース = 1 回の ChangeResourceRecordSets（RecordSets の要素ごとに Change）
 * レコードのリソースは DependsOn を守ってテンプレート順に送り、1 つでも拒否されれば拒否（CloudFormation のスタックと同じ）。
 * 前提（ゾーン・VPC・ヘルスチェック・コレクション）で失敗すれば inconclusive。
 *
 * CloudFormation と API の違い（写像で直すもの）:
 *   HostedZoneId の Ref <Zone>      -> 作ったゾーンの Id。HostedZoneName はテンプレートのゾーン名（末尾の . の有無を除いて一致
 *                                      するもの）に解く。一致しなければ MapperError（末尾の . 自体の制約は translationLoss）
 *   TTL / Weight / Bias              -> 文字列リテラルも整数に（CloudFormation の TTL は文字列型）
 *   MultiValueAnswer / EvaluateTargetHealth -> "true" / "false" も真偽値に。AliasTarget.EvaluateTargetHealth が無ければ false
 *                                      （API では必須、CloudFormation のハンドラーは false を送る）
 *   ResourceRecords ["v"]            -> [{ Value: "v" }]
 *   AliasTarget.HostedZoneId の Ref <Zone> -> 作ったゾーンの Id（/hostedzone/ を除いたもの。CloudFormation の Ref と同じ形）
 *   Fn::Sub の ${AWS::StackName} / ${AWS::Region} -> 固定のスタック名 / us-east-1（コレクション名などに使われる）
 * 写像表に無い項目、それ以外の組み込み関数、知らないリソースタイプ（プローブのカスタムリソースを含む）は MapperError。
 * 黙って捨てると、送っていない入力をエミュレータが「受理した」ことになる。
 *
 * 往復: ListResourceRecordSets で Name / Type / SetIdentifier が一致するレコードを探し、送った項目が同じ値で戻るかを見る。
 * Name と AliasTarget.DNSName は DNS 名として比べる（小文字化、末尾の .、\052 = *）。
 */
import { randomBytes } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
// client-ec2 は bundledDeps（quota worker 用）なので依存にある
import { CreateVpcCommand, DeleteVpcCommand, EC2Client } from '@aws-sdk/client-ec2';
// scripts/ は開発時だけ走る（client-route-53 は list-refresh テスト用の devDependency）
// eslint-disable-next-line import/no-extraneous-dependencies
import {
  AssociateVPCWithHostedZoneCommand,
  ChangeCidrCollectionCommand,
  ChangeResourceRecordSetsCommand,
  CreateCidrCollectionCommand,
  CreateHealthCheckCommand,
  CreateHostedZoneCommand,
  DeleteCidrCollectionCommand,
  DeleteHealthCheckCommand,
  DeleteHostedZoneCommand,
  ListCidrLocationsCommand,
  ListResourceRecordSetsCommand,
  Route53Client,
} from '@aws-sdk/client-route-53';
import {
  ApiFamily, canonicalJson, clientConfig, clone, EmulatorConnection, EmulatorOutcome, KnownGap,
  localOnly, MapperError, Mutant, serviceError, subsetMismatches,
} from './family';
import { mapConfig as mapHealthCheckConfig, MappedConfig } from './route53-healthcheck';

// ---------------------------------------------------------------- mapper

const ZONE_TYPE = 'AWS::Route53::HostedZone';
const RS_TYPE = 'AWS::Route53::RecordSet';
const RSG_TYPE = 'AWS::Route53::RecordSetGroup';
const HC_TYPE = 'AWS::Route53::HealthCheck';
const COLL_TYPE = 'AWS::Route53::CidrCollection';
const VPC_TYPE = 'AWS::EC2::VPC';
const RECORD_TYPES = [RS_TYPE, RSG_TYPE];
export const STACK_NAME = 'cdkpf-emu';
const REGION = 'us-east-1';

/** 送信時に作った前提リソースの実 Id に置き換える占位文字列。 */
export const ZONE_TOKEN = '<<zone>>';
export const refToken = (id: string) => `<<ref:${id}>>`;

const isObj = (v: unknown): v is Record<string, any> => v !== null && typeof v === 'object' && !Array.isArray(v);

function only(o: Record<string, any>, allowed: readonly string[], where: string): void {
  const unknown = Object.keys(o).filter((k) => !allowed.includes(k));
  if (unknown.length) throw new MapperError(`unhandled fields in ${where}: ${unknown.sort().join(', ')}`);
}

function str(v: unknown, where: string): string {
  if (typeof v === 'string') return v;
  if (isObj(v) && Object.keys(v).length === 1 && typeof v['Fn::Sub'] === 'string') {
    const s = v['Fn::Sub'].replace(/\$\{AWS::StackName\}/g, STACK_NAME).replace(/\$\{AWS::Region\}/g, REGION);
    if (/\$\{/.test(s)) throw new MapperError(`${where}: Fn::Sub with variables other than AWS::StackName / AWS::Region: ${v['Fn::Sub']}`);
    return s;
  }
  if (isObj(v) && Object.keys(v).length === 1 && v.Ref === 'AWS::Region') return REGION;
  throw new MapperError(`${where}: not a string literal: ${JSON.stringify(v)}`);
}

function int(v: unknown, where: string): number {
  if (typeof v === 'number' && Number.isInteger(v)) return v;
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return Number(v);
  throw new MapperError(`${where}: not an integer literal: ${JSON.stringify(v)}`);
}

function bool(v: unknown, where: string): boolean {
  if (typeof v === 'boolean') return v;
  if (v === 'true' || v === 'false') return v === 'true';
  throw new MapperError(`${where}: not a boolean literal: ${JSON.stringify(v)}`);
}

/** Ref x / Fn::GetAtt [x, attr] / "x.attr" -> x（attr は attrs のどれか）。 */
function refTo(v: unknown, attrs: readonly string[]): string | undefined {
  if (!isObj(v) || Object.keys(v).length !== 1) return undefined;
  if (typeof v.Ref === 'string') return v.Ref;
  const ga = v['Fn::GetAtt'];
  if (Array.isArray(ga) && ga.length === 2 && typeof ga[0] === 'string' && attrs.includes(ga[1])) return ga[0];
  if (typeof ga === 'string') { const [a, b] = ga.split('.'); if (b !== undefined && attrs.includes(b)) return a; }
  return undefined;
}

const dnsName = (s: string) => {
  const l = s.toLowerCase().replace(/\\(\d{3})/g, (_m, o: string) => String.fromCharCode(parseInt(o, 8)));
  return l.endsWith('.') ? l : `${l}.`;
};

export type Rrset = Record<string, any>;
export interface Batch { readonly id: string; readonly comment?: string; readonly changes: Rrset[] }
export interface Zone { readonly id: string; readonly name: string; readonly comment?: string; readonly vpcs: { VPCRegion: string; VPCId: string }[] }
export interface RecordPlan {
  readonly zone: Zone;
  readonly vpcs: Record<string, { CidrBlock: string }>;
  readonly healthChecks: Record<string, MappedConfig>;
  readonly collections: Record<string, { Name: string; Locations: { LocationName: string; CidrList: string[] }[] }>;
  readonly batches: Batch[];
}

const RECORD_FIELDS = ['AliasTarget', 'CidrRoutingConfig', 'Failover', 'GeoLocation', 'GeoProximityLocation', 'HealthCheckId', 'MultiValueAnswer',
  'Name', 'Region', 'ResourceRecords', 'SetIdentifier', 'TTL', 'Type', 'Weight'];

/** CloudFormation の 1 レコード -> ResourceRecordSet（前提リソースは占位文字列）。 */
export function mapRecord(r: unknown, resources: Record<string, any>, where: string): Rrset {
  if (!isObj(r)) throw new MapperError(`${where}: not an object`);
  only(r, RECORD_FIELDS, where);
  const out: Rrset = {};
  for (const k of ['Name', 'Type', 'SetIdentifier', 'Region', 'Failover'] as const) if (r[k] !== undefined) out[k] = str(r[k], `${where}.${k}`);
  if (r.TTL !== undefined) out.TTL = int(r.TTL, `${where}.TTL`);
  if (r.Weight !== undefined) out.Weight = int(r.Weight, `${where}.Weight`);
  if (r.MultiValueAnswer !== undefined) out.MultiValueAnswer = bool(r.MultiValueAnswer, `${where}.MultiValueAnswer`);
  if (r.ResourceRecords !== undefined) {
    if (!Array.isArray(r.ResourceRecords)) throw new MapperError(`${where}.ResourceRecords: not a list: ${JSON.stringify(r.ResourceRecords)}`);
    out.ResourceRecords = r.ResourceRecords.map((v: unknown, i: number) => ({ Value: str(v, `${where}.ResourceRecords[${i}]`) }));
  }
  if (r.HealthCheckId !== undefined) {
    const id = refTo(r.HealthCheckId, ['HealthCheckId']);
    if (id !== undefined) {
      if (resources[id]?.Type !== HC_TYPE) throw new MapperError(`${where}.HealthCheckId: ${id} is not an ${HC_TYPE} of the template`);
      out.HealthCheckId = refToken(id);
    } else {
      out.HealthCheckId = str(r.HealthCheckId, `${where}.HealthCheckId`);
    }
  }
  if (r.AliasTarget !== undefined) {
    const w = `${where}.AliasTarget`;
    const a = r.AliasTarget;
    if (!isObj(a)) throw new MapperError(`${w}: not an object`);
    only(a, ['DNSName', 'HostedZoneId', 'EvaluateTargetHealth'], w);
    const at: Rrset = {};
    if (a.DNSName !== undefined) at.DNSName = str(a.DNSName, `${w}.DNSName`);
    if (a.HostedZoneId !== undefined) {
      const z = refTo(a.HostedZoneId, ['Id']);
      if (z !== undefined) {
        if (resources[z]?.Type !== ZONE_TYPE) throw new MapperError(`${w}.HostedZoneId: ${z} is not an ${ZONE_TYPE} of the template`);
        at.HostedZoneId = ZONE_TOKEN;
      } else {
        at.HostedZoneId = str(a.HostedZoneId, `${w}.HostedZoneId`);
      }
    }
    at.EvaluateTargetHealth = a.EvaluateTargetHealth === undefined ? false : bool(a.EvaluateTargetHealth, `${w}.EvaluateTargetHealth`);
    out.AliasTarget = at;
  }
  if (r.GeoLocation !== undefined) {
    const w = `${where}.GeoLocation`;
    if (!isObj(r.GeoLocation)) throw new MapperError(`${w}: not an object`);
    only(r.GeoLocation, ['ContinentCode', 'CountryCode', 'SubdivisionCode'], w);
    out.GeoLocation = Object.fromEntries(Object.entries(r.GeoLocation).map(([k, v]) => [k, str(v, `${w}.${k}`)]));
  }
  if (r.GeoProximityLocation !== undefined) {
    const w = `${where}.GeoProximityLocation`;
    const g = r.GeoProximityLocation;
    if (!isObj(g)) throw new MapperError(`${w}: not an object`);
    only(g, ['AWSRegion', 'LocalZoneGroup', 'Bias', 'Coordinates'], w);
    const o: Rrset = {};
    if (g.AWSRegion !== undefined) o.AWSRegion = str(g.AWSRegion, `${w}.AWSRegion`);
    if (g.LocalZoneGroup !== undefined) o.LocalZoneGroup = str(g.LocalZoneGroup, `${w}.LocalZoneGroup`);
    if (g.Bias !== undefined) o.Bias = int(g.Bias, `${w}.Bias`);
    if (g.Coordinates !== undefined) {
      if (!isObj(g.Coordinates)) throw new MapperError(`${w}.Coordinates: not an object`);
      only(g.Coordinates, ['Latitude', 'Longitude'], `${w}.Coordinates`);
      o.Coordinates = Object.fromEntries(Object.entries(g.Coordinates).map(([k, v]) => [k, str(v, `${w}.Coordinates.${k}`)]));
    }
    out.GeoProximityLocation = o;
  }
  if (r.CidrRoutingConfig !== undefined) {
    const w = `${where}.CidrRoutingConfig`;
    const c = r.CidrRoutingConfig;
    if (!isObj(c)) throw new MapperError(`${w}: not an object`);
    only(c, ['CollectionId', 'LocationName'], w);
    const o: Rrset = {};
    if (c.CollectionId !== undefined) {
      const id = refTo(c.CollectionId, ['Id']);
      if (id !== undefined) {
        if (resources[id]?.Type !== COLL_TYPE) throw new MapperError(`${w}.CollectionId: ${id} is not an ${COLL_TYPE} of the template`);
        o.CollectionId = refToken(id);
      } else {
        o.CollectionId = str(c.CollectionId, `${w}.CollectionId`);
      }
    }
    if (c.LocationName !== undefined) o.LocationName = str(c.LocationName, `${w}.LocationName`);
    out.CidrRoutingConfig = o;
  }
  return out;
}

const RESOURCE_KEYS = ['Type', 'Properties', 'DependsOn'];

/** 占位のゾーン（テンプレートにゾーンが無く、レコードが文字列の HostedZoneId で既存ゾーンを指すとき）の論理 ID。 */
export const LITERAL_ZONE = '<<literal zone>>';

/**
 * ゾーンが無く、すべてのレコードが同じ文字列の HostedZoneId を持つテンプレート: その ID は既存のゾーンを指すので、
 * 最初のレコードの Name から先頭のラベルを除いた名前のゾーンを作って代わりにする。
 */
function literalZone(resources: Record<string, any>): Zone | undefined {
  const recs = Object.values(resources).filter((r) => RECORD_TYPES.includes(r?.Type));
  const zoneIds = new Set(recs.map((r) => r?.Properties?.HostedZoneId));
  const [only1] = [...zoneIds];
  if (!recs.length || zoneIds.size !== 1 || typeof only1 !== 'string') return undefined;
  const first = recs[0].Type === RS_TYPE ? recs[0].Properties : recs[0].Properties?.RecordSets?.[0];
  const name = typeof first?.Name === 'string' ? first.Name.replace(/\.$/, '') : '';
  if (!name.includes('.')) return undefined;
  return { id: LITERAL_ZONE, name: `${name.slice(name.indexOf('.') + 1)}.`, vpcs: [] };
}

function zoneOf(resources: Record<string, any>): Zone {
  const zones = Object.keys(resources).filter((k) => resources[k]?.Type === ZONE_TYPE);
  if (zones.length === 0) {
    const z = literalZone(resources);
    if (z) return z;
  }
  if (zones.length !== 1) throw new MapperError(`expected exactly one ${ZONE_TYPE}, found ${zones.length}`);
  const id = zones[0];
  const res = resources[id];
  only(res, RESOURCE_KEYS, id);
  const p = res.Properties;
  if (!isObj(p)) throw new MapperError(`${id}: no Properties`);
  only(p, ['Name', 'VPCs', 'HostedZoneConfig'], `${id}.Properties`);
  const name = str(p.Name, `${id}.Name`);
  let comment: string | undefined;
  if (p.HostedZoneConfig !== undefined) {
    if (!isObj(p.HostedZoneConfig)) throw new MapperError(`${id}.HostedZoneConfig: not an object`);
    only(p.HostedZoneConfig, ['Comment'], `${id}.HostedZoneConfig`);
    if (p.HostedZoneConfig.Comment !== undefined) comment = str(p.HostedZoneConfig.Comment, `${id}.HostedZoneConfig.Comment`);
  }
  const vpcs: { VPCRegion: string; VPCId: string }[] = [];
  if (p.VPCs !== undefined) {
    if (!Array.isArray(p.VPCs)) throw new MapperError(`${id}.VPCs: not a list`);
    p.VPCs.forEach((v: unknown, i: number) => {
      const w = `${id}.VPCs[${i}]`;
      if (!isObj(v)) throw new MapperError(`${w}: not an object`);
      only(v, ['VPCId', 'VPCRegion'], w);
      const r = refTo(v.VPCId, []);
      let vpcId: string;
      if (r !== undefined) {
        if (resources[r]?.Type !== VPC_TYPE) throw new MapperError(`${w}.VPCId: ${r} is not an ${VPC_TYPE} of the template`);
        vpcId = refToken(r);
      } else {
        vpcId = str(v.VPCId, `${w}.VPCId`);
      }
      vpcs.push({ VPCRegion: str(v.VPCRegion, `${w}.VPCRegion`), VPCId: vpcId });
    });
  }
  return { id, name, ...(comment !== undefined ? { comment } : {}), vpcs };
}

function dependsOn(res: any): string[] {
  const d = res?.DependsOn;
  if (d === undefined) return [];
  return Array.isArray(d) ? d.map(String) : [String(d)];
}

export function plan(template: any): RecordPlan {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const zone = zoneOf(resources);
  const vpcs: RecordPlan['vpcs'] = {};
  const healthChecks: RecordPlan['healthChecks'] = {};
  const collections: RecordPlan['collections'] = {};
  const records: string[] = [];
  for (const [id, res] of Object.entries(resources)) {
    if (!isObj(res)) throw new MapperError(`${id}: not an object`);
    if (id === zone.id) continue;
    only(res, RESOURCE_KEYS, id);
    const p = res.Properties;
    switch (res.Type) {
      case VPC_TYPE:
        if (!isObj(p)) throw new MapperError(`${id}: no Properties`);
        only(p, ['CidrBlock'], `${id}.Properties`);
        vpcs[id] = { CidrBlock: str(p.CidrBlock, `${id}.CidrBlock`) };
        break;
      case HC_TYPE: {
        if (!isObj(p)) throw new MapperError(`${id}: no Properties`);
        only(p, ['HealthCheckConfig'], `${id}.Properties`);
        if (isObj(p.HealthCheckConfig) && p.HealthCheckConfig.ChildHealthChecks !== undefined) throw new MapperError(`${id}: calculated health checks are not mapped`);
        healthChecks[id] = mapHealthCheckConfig(p.HealthCheckConfig, resources, `${id}.HealthCheckConfig`);
        break;
      }
      case COLL_TYPE: {
        if (!isObj(p)) throw new MapperError(`${id}: no Properties`);
        only(p, ['Name', 'Locations'], `${id}.Properties`);
        const locs = p.Locations ?? [];
        if (!Array.isArray(locs)) throw new MapperError(`${id}.Locations: not a list`);
        collections[id] = {
          Name: str(p.Name, `${id}.Name`),
          Locations: locs.map((l: unknown, i: number) => {
            const w = `${id}.Locations[${i}]`;
            if (!isObj(l)) throw new MapperError(`${w}: not an object`);
            only(l, ['LocationName', 'CidrList'], w);
            if (!Array.isArray(l.CidrList)) throw new MapperError(`${w}.CidrList: not a list`);
            return { LocationName: str(l.LocationName, `${w}.LocationName`), CidrList: l.CidrList.map((c: unknown, j: number) => str(c, `${w}.CidrList[${j}]`)) };
          }),
        };
        break;
      }
      case RS_TYPE: case RSG_TYPE:
        records.push(id);
        break;
      default:
        throw new MapperError(`resource ${id}: type ${res.Type} is not mapped`);
    }
  }
  if (!records.length) throw new MapperError('no record set in the template');

  const zoneRef = (p: Record<string, any>, where: string) => {
    if (p.HostedZoneId !== undefined && p.HostedZoneName !== undefined) throw new MapperError(`${where}: both HostedZoneId and HostedZoneName`);
    if (p.HostedZoneId !== undefined) {
      if (zone.id === LITERAL_ZONE && typeof p.HostedZoneId === 'string') return;
      const z = refTo(p.HostedZoneId, ['Id']);
      if (z !== zone.id) throw new MapperError(`${where}.HostedZoneId: not a reference to the template's hosted zone: ${JSON.stringify(p.HostedZoneId)}`);
    } else if (p.HostedZoneName !== undefined) {
      const n = str(p.HostedZoneName, `${where}.HostedZoneName`);
      if (dnsName(n) !== dnsName(zone.name)) throw new MapperError(`${where}.HostedZoneName: ${n} is not the template's hosted zone ${zone.name}`);
    } else {
      throw new MapperError(`${where}: no HostedZoneId or HostedZoneName`);
    }
  };

  const batchOf = (id: string): Batch => {
    const res = resources[id];
    const p = res.Properties;
    if (!isObj(p)) throw new MapperError(`${id}: no Properties`);
    if (res.Type === RS_TYPE) {
      const { HostedZoneId: _z, HostedZoneName: _n, Comment, ...rec } = p;
      zoneRef(p, id);
      return { id, ...(Comment !== undefined ? { comment: str(Comment, `${id}.Comment`) } : {}), changes: [mapRecord(rec, resources, id)] };
    }
    only(p, ['HostedZoneId', 'HostedZoneName', 'Comment', 'RecordSets'], `${id}.Properties`);
    zoneRef(p, id);
    if (!Array.isArray(p.RecordSets)) throw new MapperError(`${id}.RecordSets: not a list`);
    return {
      id,
      ...(p.Comment !== undefined ? { comment: str(p.Comment, `${id}.Comment`) } : {}),
      changes: p.RecordSets.map((r: unknown, i: number) => mapRecord(r, resources, `${id}.RecordSets[${i}]`)),
    };
  };

  // DependsOn（レコード同士）を守ったテンプレート順
  const order: string[] = [];
  const visit = (id: string, path: string[]) => {
    if (order.includes(id)) return;
    if (path.includes(id)) throw new MapperError(`DependsOn cycle: ${[...path, id].join(' -> ')}`);
    for (const d of dependsOn(resources[id])) {
      if (!resources[d]) throw new MapperError(`${id}.DependsOn: ${d} is not in the template`);
      if (records.includes(d)) visit(d, [...path, id]);
    }
    order.push(id);
  };
  for (const id of records) visit(id, []);
  return { zone, vpcs, healthChecks, collections, batches: order.map(batchOf) };
}

export function toApiInput(template: any): unknown {
  const p = plan(template);
  return {
    HostedZone: { Name: p.zone.name, ...(p.zone.comment !== undefined ? { Comment: p.zone.comment } : {}), ...(p.zone.vpcs.length ? { VPCs: p.zone.vpcs } : {}) },
    ...(Object.keys(p.vpcs).length ? { Vpcs: p.vpcs } : {}),
    ...(Object.keys(p.healthChecks).length ? { HealthChecks: p.healthChecks } : {}),
    ...(Object.keys(p.collections).length ? { CidrCollections: p.collections } : {}),
    ChangeBatches: p.batches.map((b) => ({ ...(b.comment !== undefined ? { Comment: b.comment } : {}), Changes: b.changes.map((c) => ({ Action: 'CREATE', ResourceRecordSet: c })) })),
  };
}

/** 占位文字列を実 Id に置き換える。 */
export function substitute<T>(v: T, ids: Record<string, string>): T {
  return JSON.parse(JSON.stringify(v), (_k, x) => {
    if (typeof x !== 'string') return x;
    const m = /^<<ref:(.+)>>$/.exec(x);
    if (m) {
      if (ids[m[1]] === undefined) throw new Error(`no id for ${m[1]}`);
      return ids[m[1]];
    }
    if (x === ZONE_TOKEN) return ids[ZONE_TOKEN];
    return x;
  });
}

// ---------------------------------------------------------------- emulator call

const clients = new WeakMap<EmulatorConnection, { r53: Route53Client; ec2: EC2Client }>();
function sdk(conn: EmulatorConnection) {
  let c = clients.get(conn);
  if (!c) {
    const host = new URL(conn.endpoint).hostname;
    c = { r53: new Route53Client(clientConfig(conn)), ec2: new EC2Client(clientConfig(conn)) };
    localOnly(c.r53, host);
    localOnly(c.ec2, host);
    clients.set(conn, c);
  }
  return c;
}

const callerReference = () => `cdkpf-${randomBytes(12).toString('hex')}`;

/** 往復の比較用: Name / DNSName を DNS 名として正規化する。 */
export function normalizeRrset(r: Rrset): Rrset {
  const o = clone(r);
  if (typeof o.Name === 'string') o.Name = dnsName(o.Name);
  if (isObj(o.AliasTarget) && typeof o.AliasTarget.DNSName === 'string') o.AliasTarget.DNSName = dnsName(o.AliasTarget.DNSName);
  return o;
}

async function call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome> {
  let p: RecordPlan;
  try {
    p = plan(template);
  } catch (e) {
    return { outcome: 'inconclusive', stage: 'mapper', errorMessage: String((e as Error).message) };
  }
  const { r53, ec2 } = sdk(conn);
  const fail = (stage: string, e: any): EmulatorOutcome => {
    const se = serviceError(e);
    return { outcome: 'inconclusive', stage, errorCode: se?.code ?? '', errorMessage: se?.message ?? String(e?.message ?? e) };
  };
  const ids: Record<string, string> = {};
  const createdVpcs: string[] = [];
  const createdHcs: string[] = [];
  const createdColls: [logicalId: string, id: string][] = [];
  let zoneId: string | undefined;
  try {
    for (const [id, v] of Object.entries(p.vpcs)) {
      try {
        const r = await ec2.send(new CreateVpcCommand({ CidrBlock: v.CidrBlock }));
        ids[id] = r.Vpc!.VpcId!;
        createdVpcs.push(ids[id]);
      } catch (e) { return fail(`prerequisite ${id}`, e); }
    }
    try {
      const vpcs = substitute(p.zone.vpcs, ids);
      const r = await r53.send(new CreateHostedZoneCommand({
        Name: p.zone.name,
        CallerReference: callerReference(),
        ...(vpcs.length ? { VPC: vpcs[0] as any } : {}),
        HostedZoneConfig: { ...(p.zone.comment !== undefined ? { Comment: p.zone.comment } : {}), PrivateZone: vpcs.length > 0 },
      }));
      zoneId = r.HostedZone!.Id!;
      ids[ZONE_TOKEN] = zoneId.replace(/^\/hostedzone\//, '');
      for (const v of vpcs.slice(1)) await r53.send(new AssociateVPCWithHostedZoneCommand({ HostedZoneId: zoneId, VPC: v as any }));
    } catch (e) { return fail('create_hosted_zone', e); }
    for (const [id, cfg] of Object.entries(p.healthChecks)) {
      try {
        const r = await r53.send(new CreateHealthCheckCommand({ CallerReference: callerReference(), HealthCheckConfig: cfg as any }));
        ids[id] = r.HealthCheck!.Id!;
        createdHcs.push(ids[id]);
      } catch (e) { return fail(`prerequisite ${id}`, e); }
    }
    for (const [id, c] of Object.entries(p.collections)) {
      try {
        const r = await r53.send(new CreateCidrCollectionCommand({ Name: c.Name, CallerReference: callerReference() }));
        ids[id] = r.Collection!.Id!;
        createdColls.push([id, ids[id]]);
        if (c.Locations.length) {
          await r53.send(new ChangeCidrCollectionCommand({
            Id: ids[id],
            Changes: c.Locations.map((l) => ({ Action: 'PUT', LocationName: l.LocationName, CidrList: l.CidrList })),
          }));
        }
      } catch (e) { return fail(`prerequisite ${id}`, e); }
    }
    const sent: Rrset[] = [];
    for (const b of p.batches) {
      const changes = substitute(b.changes, ids);
      try {
        await r53.send(new ChangeResourceRecordSetsCommand({
          HostedZoneId: zoneId,
          ChangeBatch: { ...(b.comment !== undefined ? { Comment: b.comment } : {}), Changes: changes.map((c) => ({ Action: 'CREATE', ResourceRecordSet: c as any })) },
        }));
      } catch (e) {
        const se = serviceError(e);
        if (!se) return fail(`change ${b.id}`, e);
        if (se.status === 501 || se.code === 'NotImplemented') return { outcome: 'inconclusive', stage: 'emulator-501', errorCode: se.code, errorMessage: se.message };
        return { outcome: 'rejected', errorCode: se.code, errorMessage: maskIds(se.message, ids) };
      }
      sent.push(...changes);
    }
    let got: Rrset[];
    try {
      got = await listAll(r53, zoneId!);
    } catch (e) { return fail('list', e); }
    const mismatches: string[] = [];
    for (const s of sent) {
      const n = normalizeRrset(s);
      const match = got.map(normalizeRrset).find((g) => g.Name === n.Name && g.Type === n.Type && (g.SetIdentifier ?? null) === (n.SetIdentifier ?? null));
      if (!match) { mismatches.push(`${n.Name} ${n.Type} ${n.SetIdentifier ?? ''}: missing in ListResourceRecordSets`.replace(/ +:/, ':')); continue; }
      mismatches.push(...subsetMismatches(canonicalJson(n), canonicalJson(match), `${n.Name} ${n.Type}${n.SetIdentifier ? ` ${n.SetIdentifier}` : ''}: `));
    }
    return { outcome: 'accepted', roundTripMismatches: mismatches };
  } finally {
    if (zoneId) {
      try {
        const rs = (await listAll(r53, zoneId)).filter((r) => !((r.Type === 'NS' || r.Type === 'SOA') && dnsName(r.Name) === dnsName(p.zone.name)));
        // エイリアスは先に（同じゾーンの別レコードを指すもの）
        for (const r of [...rs.filter((x) => x.AliasTarget), ...rs.filter((x) => !x.AliasTarget)]) {
          await r53.send(new ChangeResourceRecordSetsCommand({ HostedZoneId: zoneId, ChangeBatch: { Changes: [{ Action: 'DELETE', ResourceRecordSet: r as any }] } })).catch(() => undefined);
        }
      } catch { /* 後片付けの失敗は判定に影響させない */ }
      await r53.send(new DeleteHostedZoneCommand({ Id: zoneId })).catch(() => undefined);
    }
    for (const id of createdHcs) await r53.send(new DeleteHealthCheckCommand({ HealthCheckId: id })).catch(() => undefined);
    for (const [logical, id] of createdColls) {
      try {
        const locs = await r53.send(new ListCidrLocationsCommand({ CollectionId: id }));
        for (const l of locs.CidrLocations ?? []) {
          const cidrs = p.collections[logical].Locations.find((x) => x.LocationName === l.LocationName)?.CidrList ?? [];
          await r53.send(new ChangeCidrCollectionCommand({ Id: id, Changes: [{ Action: 'DELETE_IF_EXISTS', LocationName: l.LocationName!, CidrList: cidrs }] })).catch(() => undefined);
        }
      } catch { /* 同上 */ }
      await r53.send(new DeleteCidrCollectionCommand({ Id: id })).catch(() => undefined);
    }
    for (const id of createdVpcs) await ec2.send(new DeleteVpcCommand({ VpcId: id })).catch(() => undefined);
  }
}

/**
 * エラー文中の、呼び出しごとに変わる Id（ゾーン・ヘルスチェック・コレクション・VPC）を占位名に戻す。
 * 資格判定のコミット済みファイルと疑いの最小化が、文面の一致で判断するため。
 */
export function maskIds(message: string, ids: Record<string, string>): string {
  let m = message;
  for (const [k, v] of Object.entries(ids)) if (v) m = m.split(v).join(k === ZONE_TOKEN ? '<zone>' : `<${k}>`);
  return m;
}

async function listAll(r53: Route53Client, zoneId: string): Promise<Rrset[]> {
  const out: Rrset[] = [];
  let start: { StartRecordName?: string; StartRecordType?: any; StartRecordIdentifier?: string } = {};
  for (let i = 0; i < 50; i++) {
    const r = await r53.send(new ListResourceRecordSetsCommand({ HostedZoneId: zoneId, ...start }));
    out.push(...(r.ResourceRecordSets ?? []) as Rrset[]);
    if (!r.IsTruncated) break;
    start = { StartRecordName: r.NextRecordName, StartRecordType: r.NextRecordType, StartRecordIdentifier: r.NextRecordIdentifier };
  }
  return out;
}

// ---------------------------------------------------------------- template helpers

/** 変異体が手を入れるレコードの在りか: RecordSet リソースの Properties、または RecordSetGroup の RecordSets[i]。 */
export interface RecordPath { readonly resource: string; readonly index?: number }

export function recordPaths(template: any): RecordPath[] {
  const resources: Record<string, any> = isObj(template?.Resources) ? template.Resources : {};
  const out: RecordPath[] = [];
  for (const [id, res] of Object.entries(resources)) {
    if (res?.Type === RS_TYPE) out.push({ resource: id });
    if (res?.Type === RSG_TYPE && Array.isArray(res.Properties?.RecordSets)) res.Properties.RecordSets.forEach((_: unknown, i: number) => out.push({ resource: id, index: i }));
  }
  return out;
}

const ZONE_KEYS = ['HostedZoneId', 'HostedZoneName', 'Comment'];

/** レコードの項目（RecordSet ならゾーン参照と Comment を除いたもの）。 */
export function recordAt(template: any, at: RecordPath): Record<string, any> {
  const res = template.Resources[at.resource];
  if (at.index !== undefined) return res.Properties.RecordSets[at.index];
  return Object.fromEntries(Object.entries(res.Properties).filter(([k]) => !ZONE_KEYS.includes(k)));
}

export const HC_HELPER = 'CdkpfHealthCheck';
export const COLL_HELPER = 'CdkpfCollection';
export const VPC_HELPER = 'CdkpfVpc';
const HC_RESOURCE = { Type: HC_TYPE, Properties: { HealthCheckConfig: { Type: 'HTTP', FullyQualifiedDomainName: 'example.com', Port: 80 } } };
const COLL_RESOURCE = {
  Type: COLL_TYPE,
  Properties: {
    Name: { 'Fn::Sub': '${AWS::StackName}-cdkpf' },
    Locations: [{ LocationName: 'loc1', CidrList: ['192.0.2.0/24'] }, { LocationName: 'loc2', CidrList: ['198.51.100.0/24'] }],
  },
};

/** at のレコードを rec にしたテンプレート。rec が参照する補助リソースを足す。 */
export function withRecord(template: any, at: RecordPath, rec: Record<string, any>): any {
  const t = clone(template);
  const res = t.Resources[at.resource];
  if (at.index !== undefined) {
    res.Properties.RecordSets[at.index] = clone(rec);
  } else {
    const keep = Object.fromEntries(Object.entries(res.Properties).filter(([k]) => ZONE_KEYS.includes(k)));
    res.Properties = { ...keep, ...clone(rec) };
  }
  return addHelpers(t);
}

function addHelpers(t: any): any {
  const s = JSON.stringify(t.Resources);
  if (s.includes(`"${HC_HELPER}"`) && !t.Resources[HC_HELPER]) t.Resources[HC_HELPER] = clone(HC_RESOURCE);
  if (s.includes(`"${COLL_HELPER}"`) && !t.Resources[COLL_HELPER]) t.Resources[COLL_HELPER] = clone(COLL_RESOURCE);
  return t;
}

/** テンプレートのゾーンの論理 ID（ゾーンが無ければ undefined）。 */
function zoneIdOf(template: any): string | undefined {
  const ids = Object.keys(template.Resources).filter((k) => template.Resources[k]?.Type === ZONE_TYPE);
  return ids.length === 1 ? ids[0] : undefined;
}

export function zoneNameOf(template: any): string {
  return dnsName(zoneOf(template.Resources).name);
}

/** ゾーンを private（VPC 1 つ）にしたテンプレート。 */
export function privateZone(template: any): any {
  const t = clone(template);
  const z = zoneIdOf(t);
  if (z === undefined || t.Resources[z].Properties.VPCs) return t;
  t.Resources[VPC_HELPER] = { Type: VPC_TYPE, Properties: { CidrBlock: '10.0.0.0/16' } };
  t.Resources[z].Properties.VPCs = [{ VPCId: { Ref: VPC_HELPER }, VPCRegion: { Ref: 'AWS::Region' } }];
  return t;
}

// ---------------------------------------------------------------- mutants

type Rec = Record<string, any>;
type Gen = Iterable<readonly [string, Rec]>;

const HEX = (n: number) => 'ab'.repeat(n / 2).slice(0, n);

/** 型ごとの RDATA の代表値（正しいもの、形の崩れたもの）。最初が正しい値。 */
export const RDATA: Record<string, string[][]> = {
  A: [['192.0.2.1'], ['192.0.2.1', '192.0.2.2'], ['256.1.1.1'], ['2001:db8::1'], ['192.0.2'], []],
  AAAA: [['2001:db8::1'], ['192.0.2.1'], ['2001:db8::g']],
  CNAME: [['target.example.com'], ['target.example.com', 'other.example.com'], ['192.0.2.1']],
  TXT: [['"hello"'], ['hello'], ['"\\777"'], ['"\\101"'], [`"${'a'.repeat(255)}"`], [`"${'a'.repeat(256)}"`], ['"a" "b"'], ['"unterminated']],
  SPF: [['"v=spf1 -all"'], ['v=spf1 -all']],
  MX: [['10 mail.example.com'], ['mail.example.com'], ['70000 mail.example.com']],
  SRV: [['1 10 5269 xmpp.example.com'], ['1 10 xmpp.example.com'], ['1 10 70000 xmpp.example.com']],
  PTR: [['host.example.com']],
  NS: [['ns1.example.com'], ['192.0.2.1']],
  NAPTR: [
    ['100 10 "U" "E2U+sip" "!^.*$!sip:info@example.com!" .'],
    ['100 10 U "E2U+sip" "!^.*$!sip:info@example.com!" .'],
    ['100 10 "U" E2U+sip "!^.*$!sip:info@example.com!" .'],
    ['100 10 "U" "E2U+sip" !^.*$!sip:info@example.com! .'],
    ['100 10 "U" "E2U+sip" "!^.*$!sip:info@example.com!" sip.example.com'],
    ['70000 10 "U" "E2U+sip" "" sip.example.com'],
    ['100 70000 "U" "E2U+sip" "" sip.example.com'],
    ['100 10 "U" "E2U+sip"'],
  ],
  CAA: [['0 issue "amazon.com"'], ['0 badtag "x"'], ['0 iodef "mailto:a@example.com"'], ['256 issue "x"'], ['0 issue amazon.com']],
  DS: [[`12345 8 2 ${HEX(64)}`], ['12345 8 2'], [`12345 8 2 ${HEX(64)} extra`]],
  SSHFP: [[`1 1 ${HEX(40)}`], [`9 1 ${HEX(40)}`], [`1 9 ${HEX(40)}`], ['1 1 zz'], ['1 1']],
  TLSA: [[`3 1 1 ${HEX(64)}`], [`4 1 1 ${HEX(64)}`], [`3 2 1 ${HEX(64)}`], [`3 1 3 ${HEX(64)}`], ['3 1 1']],
  HTTPS: [['1 . alpn=h2'], ['0 example.com.'], ['65536 . alpn=h2'], ['1 . foo=bar'], ['1 . no-default-alpn'], ['1 . no-default-alpn alpn=h2'], ['1 . port=abc'], ['1 . port=443'], ['1']],
  SVCB: [['1 svc.example.com. alpn=h2'], ['65536 . alpn=h2'], ['1 . key65000=x'], ['1 . mandatory=alpn']],
};

/** 1 レコードの項目と代表値（値域の内側・両端・外側）。ゾーン名に依存するもの（Name）は別。 */
export const FIELD_VALUES: Record<string, unknown[]> = {
  TTL: ['60', '0', '2147483647', '2147483648', '-1'],
  Weight: [10, 0, 255, 256, -1],
  SetIdentifier: ['s9', '', 'a'.repeat(128), 'a'.repeat(129)],
  Region: ['us-east-1', 'eu-west-1', 'mars-1', 'us-east-1a'],
  Failover: ['PRIMARY', 'SECONDARY', 'primary', ''],
  MultiValueAnswer: [true, false],
  GeoLocation: [
    { CountryCode: 'US' }, { ContinentCode: 'EU' }, { CountryCode: 'US', SubdivisionCode: 'WA' }, { CountryCode: '*' }, { CountryCode: 'XX' },
    { ContinentCode: 'XX' }, { CountryCode: 'JP', SubdivisionCode: '13' }, { ContinentCode: 'EU', CountryCode: 'FR' }, { SubdivisionCode: 'WA' },
    { CountryCode: 'UA', SubdivisionCode: '30' }, { CountryCode: 'US', SubdivisionCode: 'XX' }, {},
  ],
  GeoProximityLocation: [
    { AWSRegion: 'us-east-1' }, { AWSRegion: 'us-east-1', Bias: 99 }, { AWSRegion: 'us-east-1', Bias: -99 }, { AWSRegion: 'us-east-1', Bias: 100 },
    { AWSRegion: 'us-east-1', Bias: -100 }, { AWSRegion: 'mars-1' }, { Coordinates: { Latitude: '47.61', Longitude: '-122.33' } },
    { Coordinates: { Latitude: '90.01', Longitude: '0' } }, { Coordinates: { Latitude: '0', Longitude: '180.01' } }, { Coordinates: { Latitude: '47.611', Longitude: '0' } },
    { LocalZoneGroup: 'us-east-1-bos-1' }, { LocalZoneGroup: 'bad' }, { AWSRegion: 'us-east-1', LocalZoneGroup: 'us-east-1-bos-1' },
    { AWSRegion: 'us-east-1', Coordinates: { Latitude: '1', Longitude: '1' } }, {},
  ],
  HealthCheckId: [{ Ref: HC_HELPER }, 'not-a-uuid', '01234567-89ab-cdef-0123-456789abcdef'],
  CidrRoutingConfig: [
    { CollectionId: { 'Fn::GetAtt': [COLL_HELPER, 'Id'] }, LocationName: 'loc1' },
    { CollectionId: { 'Fn::GetAtt': [COLL_HELPER, 'Id'] }, LocationName: '*' },
    { CollectionId: { 'Fn::GetAtt': [COLL_HELPER, 'Id'] }, LocationName: 'nope' },
    { CollectionId: { 'Fn::GetAtt': [COLL_HELPER, 'Id'] }, LocationName: 'bad location!' },
    { CollectionId: 'not-a-uuid', LocationName: 'loc1' },
  ],
  AliasTarget: [
    { DNSName: 'd111111abcdef8.cloudfront.net', HostedZoneId: 'Z2FDTNDATAQYW2', EvaluateTargetHealth: false },
    { DNSName: 'd111111abcdef8.cloudfront.net', HostedZoneId: 'Z14GRHDCWA56QT', EvaluateTargetHealth: false },
    { DNSName: 'd111111abcdef8.cloudfront.net', HostedZoneId: 'Z2FDTNDATAQYW2', EvaluateTargetHealth: true },
    { DNSName: 'my-lb-1234567890.us-east-1.elb.amazonaws.com.', HostedZoneId: 'Z35SXDOTRQ7X7K', EvaluateTargetHealth: true },
    { DNSName: 's3-website-us-east-1.amazonaws.com', HostedZoneId: 'Z3AQBSTGFYJSTF', EvaluateTargetHealth: false },
    { DNSName: 's3-website-us-east-1.amazonaws.com', HostedZoneId: 'Z2FDTNDATAQYW2', EvaluateTargetHealth: false },
    { DNSName: 'a1234567890abcdef.awsglobalaccelerator.com', HostedZoneId: 'Z2BJ6XQ5FK7U4H', EvaluateTargetHealth: false },
    { DNSName: 'nothing.example.org', HostedZoneId: { Ref: '__ZONE__' }, EvaluateTargetHealth: false },
  ],
  Type: ['A', 'a', 'A6', ''],
};

/** ゾーン名から作る Name の候補。 */
export function nameValues(zone: string): string[] {
  const z = zone.replace(/\.$/, '');
  return [
    `www.${z}`, `${z}`, `*.${z}`, `a.*.${z}`, `${'a'.repeat(63)}.${z}`, `${'a'.repeat(64)}.${z}`, `xn--bad.${z}`, `xn--bcher-kva.${z}`,
    `under_score.${z}`, `sp ace.${z}`, `www.other.example.`, `WWW.${z}`, `${Array.from({ length: 4 }, () => 'a'.repeat(60)).join('.')}.${z}`,
    `w\\052w.${z}`,
  ];
}

function zoneRefFix(v: unknown, zoneId: string): unknown {
  return JSON.parse(JSON.stringify(v).replace(/"__ZONE__"/g, JSON.stringify(zoneId)));
}

function* gOmission(base: Rec): Gen {
  for (const k of Object.keys(base)) { const c = clone(base); delete c[k]; yield ['omission', c]; }
}

function* gValues(base: Rec, zone: string, zoneId: string): Gen {
  for (const [k, vs] of Object.entries(FIELD_VALUES)) {
    for (const v of vs) { const c = clone(base); c[k] = zoneRefFix(v, zoneId); yield [k in base ? `value-${k}` : `added-${k}`, c]; }
  }
  for (const n of nameValues(zone)) { const c = clone(base); c.Name = n; yield ['value-Name', c]; }
}

/** 型 x RDATA。エイリアスなら外して ResourceRecords + TTL にする。 */
function* gRdata(base: Rec): Gen {
  for (const [t, vs] of Object.entries(RDATA)) {
    for (const v of vs) {
      const c = clone(base);
      delete c.AliasTarget;
      c.Type = t;
      c.ResourceRecords = v;
      c.TTL ??= '60';
      yield [`rdata-${t}`, c];
    }
  }
}

/** ResourceRecords の個数（400 の上限）。 */
function* gCount(base: Rec): Gen {
  if (!Array.isArray(base.ResourceRecords) || base.Type !== 'A') return;
  for (const n of [400, 401]) {
    const c = clone(base);
    c.ResourceRecords = Array.from({ length: n }, (_, i) => `10.${Math.floor(i / 250)}.${i % 250}.1`);
    yield ['count-ResourceRecords', c];
  }
}

function* groupMutants(pass: any): Iterable<Mutant> {
  for (const [id, res] of Object.entries<any>(pass.Resources)) {
    if (res?.Type !== RSG_TYPE || !Array.isArray(res.Properties?.RecordSets)) continue;
    const rs = res.Properties.RecordSets;
    const set = (list: any[]) => { const t = clone(pass); t.Resources[id].Properties.RecordSets = list; return addHelpers(t); };
    for (let i = 0; i < rs.length; i++) yield ['group-drop', set(rs.filter((_: unknown, j: number) => j !== i))];
    yield ['group-duplicate', set([...rs, clone(rs[0])])];
    yield ['group-empty', set([])];
    if (rs.length >= 2) {
      const same = clone(rs); same[1].SetIdentifier = same[0].SetIdentifier; yield ['group-same-setid', set(same)];
      const ttl = clone(rs); ttl[1].TTL = '999'; yield ['group-ttl-differs', set(ttl)];
      const plain = clone(rs); for (const r of plain) { delete r.SetIdentifier; delete r.Weight; delete r.GeoLocation; delete r.GeoProximityLocation; delete r.Region; delete r.Failover; delete r.CidrRoutingConfig; } yield ['group-no-policy', set(plain)];
      const mixed = clone(rs); delete mixed[1].SetIdentifier; delete mixed[1].Weight; delete mixed[1].GeoProximityLocation; delete mixed[1].GeoLocation; delete mixed[1].Region; yield ['group-mixed-policy', set(mixed)];
    }
    const z = zoneNameOf(pass).replace(/\.$/, '');
    yield ['group-cname-collision', set([...rs, { Name: rs[0].Name, Type: 'CNAME', TTL: '60', ResourceRecords: ['target.example.com'] }])];
    for (const n of [100, 101]) {
      yield ['group-weighted-count', set(Array.from({ length: n }, (_, i) => ({ Name: `w.${z}`, Type: 'A', TTL: '60', ResourceRecords: ['192.0.2.1'], SetIdentifier: `s${i}`, Weight: 1 })))];
    }
    for (const n of [30, 31]) {
      yield ['group-geoproximity-count', set(Array.from({ length: n }, (_, i) => ({ Name: `g.${z}`, Type: 'A', TTL: '60', ResourceRecords: ['192.0.2.1'], SetIdentifier: `s${i}`, GeoProximityLocation: { Coordinates: { Latitude: String(i), Longitude: '0' } } })))];
    }
    yield ['group-latency-same-region', set([0, 1].map((i) => ({ Name: `l.${z}`, Type: 'A', TTL: '60', ResourceRecords: ['192.0.2.1'], SetIdentifier: `s${i}`, Region: 'us-east-1' })))];
    yield ['group-geo-same-location', set([0, 1].map((i) => ({ Name: `g.${z}`, Type: 'A', TTL: '60', ResourceRecords: ['192.0.2.1'], SetIdentifier: `s${i}`, GeoLocation: { CountryCode: 'US' } })))];
    yield ['group-cidr-two-collections', addHelpers(set([0, 1].map((i) => ({
      Name: `c.${z}`, Type: 'A', TTL: '60', ResourceRecords: ['192.0.2.1'], SetIdentifier: `s${i}`,
      CidrRoutingConfig: { CollectionId: i === 0 ? { 'Fn::GetAtt': [COLL_HELPER, 'Id'] } : 'not-a-uuid', LocationName: 'loc1' },
    }))))];
    break; // 最初のグループだけ
  }
}

// ---------------------------------------------------------------- known gaps

/** 本物の AWS で測った API と CloudFormation の差はまだ無い（疑いは real-deploy ゲートで確かめてから足す）。 */
export const KNOWN_GAPS: KnownGap[] = [];

// ---------------------------------------------------------------- family

const R = 'pf-route53-';
let selected: Set<string> | undefined;

/** rules/route53/ の meta.yaml で RecordSet / RecordSetGroup を対象に持つルール（ヘルスチェック ファミリーの分は除く）。 */
function recordRuleIds(): Set<string> {
  if (selected) return selected;
  const dir = path.join(__dirname, '..', '..', 'rules', 'route53');
  selected = new Set(fs.readdirSync(dir).filter((id) => {
    const meta = path.join(dir, id, 'meta.yaml');
    if (!fs.existsSync(meta)) return false;
    const line = /^resourceTypes:\s*\[(.*)\]/m.exec(fs.readFileSync(meta, 'utf8'))?.[1] ?? '';
    return line.split(',').map((s) => s.trim()).some((t) => RECORD_TYPES.includes(t));
  }));
  return selected;
}

export const route53RecordSet: ApiFamily = {
  name: 'route53-recordset',
  resourceTypes: [ZONE_TYPE, RS_TYPE, RSG_TYPE, HC_TYPE, COLL_TYPE, VPC_TYPE],
  selectRules: (ids) => ids.filter((id) => id.startsWith(R) && !id.startsWith(`${R}healthcheck-`) && recordRuleIds().has(id)).sort(),
  translationLoss: {
    [`${R}zonename-trailing-dot`]: 'HostedZoneName is resolved by CloudFormation before any Route 53 call; ChangeResourceRecordSets takes only a zone id',
  },
  notApplicable: {
    [`${R}hostedzone-nameservers-private`]: 'the failure is CloudFormation resolving Fn::GetAtt NameServers on a private zone, which has none; no Route 53 call carries it',
    [`${R}cidr-same-collection-in-group`]: 'the committed templates keep literal collection ids and judge the constraint through a probe custom resource that creates two real collections; the mapper does not run probes',
  },
  knownGaps: KNOWN_GAPS,
  toApiInput,
  canonical: canonicalJson,
  call,
  *mutants(ruleId, pass, fail) {
    yield ['base-pass', pass];
    yield ['base-fail', fail];
    const zone = zoneNameOf(pass);
    const zoneId = zoneIdOf(pass) ?? 'Zone';
    const paths = recordPaths(pass);
    if (!paths.length) return;
    const at = paths[paths.length - 1];
    const base = recordAt(pass, at);
    for (const g of [gOmission(base), gValues(base, zone, zoneId), gRdata(base), gCount(base)]) {
      for (const [kind, c] of g) yield [kind, withRecord(pass, at, c)];
    }
    yield* groupMutants(pass);
    yield ['zone-private', privateZone(pass)];
    for (const [kind, c] of [...gValues(base, zone, zoneId)].filter(([k]) => /HealthCheckId|CidrRoutingConfig|AliasTarget/.test(k))) {
      yield [`private-${kind}`, privateZone(withRecord(pass, at, c))];
    }
    void ruleId;
  },
  *removalCandidates(template): Iterable<Mutant> {
    // 大きいグループ（変異体の 100 件超え）では項目の削除は試さず、要素の削除だけにする（候補が数百になる）
    const paths = recordPaths(template);
    for (const at of paths.length > 8 ? [] : paths) {
      const rec = recordAt(template, at);
      for (const k of Object.keys(rec)) { const n = clone(rec); delete n[k]; yield [`remove ${at.resource}${at.index !== undefined ? `[${at.index}]` : ''}.${k}`, withRecord(template, at, n)]; }
      if (Array.isArray(rec.ResourceRecords) && rec.ResourceRecords.length > 1) {
        const n = clone(rec); n.ResourceRecords = n.ResourceRecords.slice(0, 1); yield [`trim ${at.resource}.ResourceRecords`, withRecord(template, at, n)];
      }
    }
    for (const [id, res] of Object.entries<any>(template.Resources)) {
      if (res?.Type === RSG_TYPE && Array.isArray(res.Properties?.RecordSets) && res.Properties.RecordSets.length > 1) {
        const n = res.Properties.RecordSets.length;
        if (n > 8) { // 半分ずつ落としてみる
          const t1 = clone(template); t1.Resources[id].Properties.RecordSets.splice(0, Math.floor(n / 2)); yield [`remove ${id}.RecordSets[0..${Math.floor(n / 2) - 1}]`, t1];
          const t2 = clone(template); t2.Resources[id].Properties.RecordSets.splice(n - 1, 1); yield [`remove ${id}.RecordSets[${n - 1}]`, t2];
          continue;
        }
        for (let i = 0; i < n; i++) {
          const t = clone(template); t.Resources[id].Properties.RecordSets.splice(i, 1); yield [`remove ${id}.RecordSets[${i}]`, t];
        }
      }
    }
  },
  focus: (template) => toApiInput(template),
};
