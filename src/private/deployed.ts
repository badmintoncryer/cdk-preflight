import * as fs from 'fs';
import * as path from 'path';
import type { IPolicyValidationContext, PolicyViolation } from 'aws-cdk-lib';
import { assemblyRoot, cacheKey, collectUnits, fetchFromAws, queueCacheWrite, type QuotaRequest } from './quota';

/**
 * デプロイ済みスタックとの照合（`compareDeployedStacks: true` のときだけ動く）。
 *
 * ルールが「このテンプレートはデプロイで落ちる」と言ったリソースが、宛先のアカウントのデプロイ済み
 * スタックに同じ論理 ID・同じ型・同じプロパティですでに居るなら、その主張は少なくともそのアカウントでは
 * 反証されている（実際にデプロイできた）。合成は止めずに warning に下げ、誤検知の報告を促す。
 *
 * 参照先のリソースまで同じであることも求める。ルールの多くは参照先（Ref / Fn::GetAtt）の値も見るので、
 * 参照先が変わっていれば主張は新しい。
 * ponytail: 参照は 1 段だけ辿る。2 段先だけが変わった組み合わせでも下げる（synth を止めない側）。
 * ponytail: AWS が後から制約を締めた場合も「デプロイ済み」として下げる。文言でその可能性に触れる。
 *
 * AWS へは読み取り（GetTemplate / DescribeStacks / DescribeStackResource）しかしない。
 */

type Resource = { Type?: string; Condition?: string; Properties?: unknown; DependsOn?: unknown };
type Template = { Resources?: Record<string, Resource> };

export interface DeployedFacts {
  readonly region: string;
  readonly callerAccount: string;
  /** `スタック名` / `スタック名/論理ID`（ネスト）→ デプロイ済みテンプレート。無ければ null */
  readonly templates: Record<string, Template | null | 'unparseable'>;
  /** 同じキー → StackStatus */
  readonly statuses: Record<string, string>;
}

export type DeployedFetcher = (req: QuotaRequest) => DeployedFacts;

export interface DeployedCompareOptions {
  /** 使い回す寿命（quotaCacheTtl と同じ値） */
  readonly ttlMs: number;
  /** 下げる対象のルール id（cdk-preflight の Rego ルール） */
  readonly ruleIds: ReadonlySet<string>;
  /** 報告しない id（Preflight.apply の exclude） */
  readonly exclude?: string[];
  /** テスト用。既定は子プロセスで AWS に問い合わせる */
  readonly fetch?: DeployedFetcher;
  readonly now?: () => number;
}

export const DEPLOYED_SKIPPED_RULE = 'pf-deployed-compare-skipped';

/**
 * テンプレートが今の姿でデプロイを終えた状態。ROLLBACK_* / UPDATE_ROLLBACK_* は失敗の後なので、
 * GetTemplate が返すテンプレートの値でデプロイが通ったとは言えない。*_IN_PROGRESS もまだ分からない。
 */
const SETTLED = new Set(['CREATE_COMPLETE', 'UPDATE_COMPLETE', 'IMPORT_COMPLETE']);

export const REPORT_URL = 'https://github.com/badmintoncryer/cdk-preflight/issues/new?template=false-positive.yml';

/**
 * `violations` のうち、cdk-preflight のルールが立てた error で、そのリソースが同じ姿でデプロイ済みのものを
 * warning に下げて返す。下げられないもの（スタックが無い・状態が終わっていない・値が違う）はそのまま。
 * 照合自体ができなかったときは理由を warning で 1 件足す。
 */
export function downgradeDeployed(
  context: Pick<IPolicyValidationContext, 'stackTemplates'>,
  violations: PolicyViolation[],
  opts: DeployedCompareOptions,
): PolicyViolation[] {
  const targets = violations.filter((v) => v.severity === 'error' && opts.ruleIds.has(v.ruleName));
  if (targets.length === 0) return violations;

  let units: ReturnType<typeof collectUnits>;
  try {
    units = collectUnits(context);
  } catch {
    return violations;
  }
  const byRegion = new Map<string | undefined, typeof units>();
  for (const u of units) byRegion.set(u.region, [...(byRegion.get(u.region) ?? []), u]);

  /** templatePath → デプロイ済みの姿（照合できるものだけ） */
  const deployedOf = new Map<string, { local: Template; deployed: Template; env: string; key: string }>();
  const extra: PolicyViolation[] = [];
  // 照合が要るテンプレートを含む環境だけ問い合わせる
  const paths = new Set(targets.flatMap((v) => v.violatingResources.map((r) => r.templatePath)));
  for (const [region, group] of byRegion) {
    if (!group.some((u) => paths.has(u.templatePath))) continue;
    let facts: DeployedFacts;
    try {
      facts = cachedFetch(group[0].templatePath, { region, stackNames: [...new Set(group.map((u) => u.stackName))], onlyTemplates: true }, opts);
    } catch (e) {
      extra.push(skipped(group[0], errorText(e)));
      continue;
    }
    for (const u of group) {
      if (u.account && /^\d{12}$/.test(u.account) && u.account !== facts.callerAccount) continue;
      const deployed = facts.templates[u.key];
      if (!deployed || deployed === 'unparseable' || !SETTLED.has(facts.statuses[u.key] ?? '')) continue;
      deployedOf.set(u.templatePath, { local: u.local, deployed, env: `${facts.callerAccount}/${facts.region}`, key: u.key });
    }
  }

  const out = violations.map((v) => {
    if (!targets.includes(v)) return v;
    const hits = v.violatingResources.map((r) => {
      const d = r.resourceLogicalId && r.templatePath ? deployedOf.get(r.templatePath) : undefined;
      return d && sameAsDeployed(d.local, d.deployed, r.resourceLogicalId!) ? { ...d, id: r.resourceLogicalId! } : undefined;
    });
    if (hits.length === 0 || hits.some((h) => h === undefined)) return v;
    const h = hits[0]!;
    return {
      ...v,
      severity: 'warning',
      description: `${v.description} (reported as a warning: ${h.key}/${h.id} is already deployed in ${h.env} with the same `
        + 'properties, so this finding may be a false positive. If that resource deployed fine, please report it at '
        + `${REPORT_URL} — unless AWS has tightened this limit since)`,
    };
  });
  return [...out, ...extra.filter((v) => !opts.exclude?.includes(v.ruleName))];
}

/**
 * 論理 ID `id` のリソースが、型・Condition・プロパティ・DependsOn まで同じでデプロイ済みか。
 * 直接参照する同じテンプレートのリソースも同じであることを求める。
 */
export function sameAsDeployed(local: Template, deployed: Template, id: string): boolean {
  const mine = local.Resources?.[id];
  if (!mine) return false;
  const ids = [id, ...referencedIds(mine).filter((r) => r !== id && local.Resources?.[r] !== undefined)];
  return ids.every((r) => {
    const a = local.Resources?.[r];
    const b = deployed.Resources?.[r];
    return a !== undefined && b !== undefined && a.Type === b.Type && canonical(strip(a)) === canonical(strip(b));
  });
}

/** 比べる部分だけ。Metadata（aws:cdk:path やアセットのパス）は比べない。 */
function strip(r: Resource): unknown {
  return { Type: r.Type, Condition: r.Condition, Properties: r.Properties, DependsOn: r.DependsOn };
}

/** Ref / Fn::GetAtt / Fn::Sub の ${X} / DependsOn が指す論理 ID。 */
export function referencedIds(r: Resource): string[] {
  const out = new Set<string>();
  const walk = (node: unknown): void => {
    if (Array.isArray(node)) {
      node.forEach(walk);
      return;
    }
    if (!node || typeof node !== 'object') return;
    for (const [k, v] of Object.entries(node)) {
      if (k === 'Ref' && typeof v === 'string') {out.add(v);} else if (k === 'Fn::GetAtt') {
        const target = Array.isArray(v) ? v[0] : typeof v === 'string' ? v.split('.')[0] : undefined;
        if (typeof target === 'string') out.add(target);
      } else if (k === 'Fn::Sub') {
        const s = Array.isArray(v) ? v[0] : v;
        if (typeof s === 'string') for (const m of s.matchAll(/\$\{([A-Za-z0-9]+)(\.[^}]*)?\}/g)) out.add(m[1]);
      }
      walk(v);
    }
  };
  walk(r.Properties);
  const deps = typeof r.DependsOn === 'string' ? [r.DependsOn] : Array.isArray(r.DependsOn) ? r.DependsOn : [];
  for (const d of deps) if (typeof d === 'string') out.add(d);
  return [...out];
}

/** キーの順序を揃えた JSON。 */
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v).sort().filter((k) => (v as any)[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonical((v as any)[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
}

function skipped(st: { stackConstructPath: string; templatePath: string }, why: string): PolicyViolation {
  return {
    ruleName: DEPLOYED_SKIPPED_RULE,
    description: `cdk-preflight did not compare the findings with the deployed stacks: ${why}.`,
    severity: 'warning',
    fix: 'Make AWS credentials for the target account available to the app process (AWS_PROFILE or AWS_* environment variables), '
      + 'with cloudformation:GetTemplate, cloudformation:DescribeStacks and cloudformation:DescribeStackResource.',
    violatingResources: [{ constructPath: st.stackConstructPath, templatePath: st.templatePath, locations: ['(template)'] }],
  };
}

function errorText(e: unknown): string {
  const stderr = (e as { stderr?: unknown })?.stderr;
  if (typeof stderr === 'string' && stderr.trim()) return stderr.trim();
  const message = (e as { message?: unknown })?.message;
  return typeof message === 'string' ? message : String(e);
}

interface CacheEntry {
  readonly at: number;
  readonly facts: DeployedFacts;
}

/** cdk.out/.cdk-preflight/deployed-cache.json。書くのは synth の後（quota.ts の pendingCache を参照）。 */
function cachedFetch(templatePath: string, req: QuotaRequest, opts: DeployedCompareOptions): DeployedFacts {
  const now = (opts.now ?? Date.now)();
  const file = path.join(assemblyRoot(templatePath), '.cdk-preflight', 'deployed-cache.json');
  const key = cacheKey(req.region);
  let cache: Record<string, CacheEntry> = {};
  try {
    cache = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    // 無い・壊れている
  }
  const hit = cache[key];
  if (hit && now - hit.at < opts.ttlMs && req.stackNames.every((n) => n in hit.facts.templates)) return hit.facts;
  const facts = (opts.fetch ?? fetchFromAws)(req) as DeployedFacts;
  cache[key] = { at: now, facts };
  queueCacheWrite(file, cache);
  return facts;
}
