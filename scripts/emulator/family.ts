/**
 * emulator-sweep の API ファミリー（S3 ライフサイクル、将来は replication / notification / website など）が
 * 実装する口と、ファミリーをまたいで使う小道具。ファミリー 1 つ = 1 モジュール（scripts/emulator/<name>.ts）で、
 * scripts/emulator-sweep.ts の FAMILIES に足せば資格判定・変異・sweep・仕上げの全段に乗る。
 *
 * ここはエンジンも rules.generated.ts も読まない（test/ から読み込んでも重くならないように）。
 */
import * as https from 'https';

/** CloudFormation のプロパティをサービス API の入力に写せなかった。黙って捨てずに必ずこれを投げる。 */
export class MapperError extends Error {}

/** エミュレータへの接続。資格情報・CA・エンドポイントは明示で、環境変数（AWS_*、HTTPS_PROXY）は読まない。 */
export interface EmulatorConnection {
  readonly endpoint: string;
  readonly region: string;
  readonly credentials: { readonly accessKeyId: string; readonly secretAccessKey: string };
  readonly ca: Buffer;
}

/** SDK v3 クライアントに渡す共通設定。プロキシを通さない専用の https.Agent を持たせる。 */
export function clientConfig(conn: EmulatorConnection) {
  return {
    endpoint: conn.endpoint,
    region: conn.region,
    credentials: conn.credentials,
    maxAttempts: 2,
    // NodeHttpHandler のコンストラクタ引数をそのまま渡せる（@smithy/node-http-handler を直接 import しないため）
    requestHandler: { httpsAgent: new https.Agent({ ca: conn.ca, keepAlive: true }) },
  };
}

/**
 * 送信直前にホスト名を確かめる middleware。エンドポイント解決（S3 Express の仮想ホストなど）が
 * どう転んでも、ローカルのエミュレータ以外には 1 リクエストも出さない。
 */
export function localOnly(client: { middlewareStack: { add: (mw: any, opts: any) => void } }, host: string): void {
  client.middlewareStack.add((next: any) => async (args: any) => {
    const h = args.request?.hostname;
    if (h !== undefined && h !== host) throw new Error(`emulator-sweep: refusing to send a request to ${h} (only ${host} is allowed)`);
    return next(args);
  }, { step: 'finalizeRequest', name: 'cdkpfEmulatorLocalOnly', priority: 'low' });
}

export interface EmulatorOutcome {
  readonly outcome: 'accepted' | 'rejected' | 'inconclusive';
  /** inconclusive のとき、どの段で止まったか（mapper / create_bucket / put / get / emulator-501）。 */
  readonly stage?: string;
  readonly errorCode?: string;
  readonly errorMessage?: string;
  /** accepted のとき: 送った入力のうち Get で同じ形で戻らなかった項目（空 = 忠実）。 */
  readonly roundTripMismatches?: string[];
}

/** 既知の「API 直叩きと CloudFormation 経由の差」。該当する検知漏れの疑いは known-gap として報告する。 */
export interface KnownGap {
  readonly id: string;
  /** 何がずれているか。 */
  readonly why: string;
  /** 本物の AWS で確かめた記録。 */
  readonly evidence: string;
  /** canonical な API 入力とエミュレータの拒否から判定する。 */
  matches(apiInput: unknown, emu: EmulatorOutcome): boolean;
}

export type Mutant = readonly [kind: string, template: any];

export interface ApiFamily {
  readonly name: string;
  /** このファミリーのテンプレートに出てくるリソースタイプ（評価するルールの刈り込みに使う。enforce と同じ）。 */
  readonly resourceTypes: readonly string[];
  /**
   * CloudFormation の区別が API の入力モデルに原理的に無く、写像で必ず潰れるルール（id -> 理由）。
   * fail プローブが受理されてもエミュレータの盲目ではないので、理由つきで not-qualified にする。
   */
  readonly translationLoss: Readonly<Record<string, string>>;
  /**
   * API を 1 回叩いて受理/拒否を見るという形そのものが当てはまらないルール（id -> 理由）。fail がデプロイ後の
   * 実行でしか起きない（プローブのカスタムリソースが要る）など。資格判定ではエミュレータを呼ばずに out-of-scope にする。
   */
  readonly notApplicable?: Readonly<Record<string, string>>;
  readonly knownGaps: readonly KnownGap[];
  /** 対象ルール（BUNDLED_RULES の id から選ぶ）。 */
  selectRules(ids: readonly string[]): string[];
  /** テンプレート -> API 入力（SDK にそのまま渡せる形）。写せなければ MapperError。 */
  toApiInput(template: any): unknown;
  /** API 入力を比較・重複排除・JSONL 用の素の JSON にする。 */
  canonical(apiInput: unknown): unknown;
  /** 前提リソースを作り、API を叩き、受理されたら Get で往復を確かめ、後片付けまでする。 */
  call(conn: EmulatorConnection, template: any): Promise<EmulatorOutcome>;
  /** pass/fail テンプレートからの変異体（1 つにつき 1 側面だけ変える）。 */
  mutants(ruleId: string, pass: any, fail: any): Iterable<Mutant>;
  /** 最小化で 1 つずつ外してみる候補。 */
  removalCandidates(template: any): Iterable<Mutant>;
  /** 差分表示に使う、テンプレート中の対象部分（ライフサイクルなら LifecycleConfiguration）。 */
  focus(template: any): unknown;
}

/** Date は秒までの ISO 文字列に、オブジェクトはキー順に、undefined は落とす。 */
export function canonicalJson(v: unknown): unknown {
  if (v instanceof Date) return v.toISOString().replace(/\.\d{3}Z$/, 'Z');
  if (Array.isArray(v)) return v.map(canonicalJson);
  if (v !== null && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v).sort()) {
      const x = (v as any)[k];
      if (x !== undefined) out[k] = canonicalJson(x);
    }
    return out;
  }
  return v;
}

/** submitted の葉がすべて returned に同じ値で入っているか。returned だけにある項目（サービスの既定値）は見ない。 */
export function subsetMismatches(submitted: unknown, returned: unknown, at = ''): string[] {
  if (submitted !== null && typeof submitted === 'object' && !Array.isArray(submitted)) {
    if (returned === null || typeof returned !== 'object' || Array.isArray(returned)) return [`${at}: object expected in Get response`];
    const out: string[] = [];
    for (const [k, v] of Object.entries(submitted)) {
      if (!(k in (returned as object))) out.push(`${at}${k}: missing in Get response`);
      else out.push(...subsetMismatches(v, (returned as any)[k], `${at}${k}.`));
    }
    return out;
  }
  if (Array.isArray(submitted)) {
    if (!Array.isArray(returned) || returned.length !== submitted.length) {
      return [`${at}: list length ${submitted.length} != ${Array.isArray(returned) ? returned.length : 'non-list'}`];
    }
    return submitted.flatMap((x, i) => subsetMismatches(x, returned[i], `${at}[${i}].`));
  }
  return submitted === returned ? [] : [`${at}: submitted ${JSON.stringify(submitted)} != returned ${JSON.stringify(returned)}`];
}

/** 葉単位の差分（a = 母体、b = 変異体）。疑いの最小例を人が読むためのもの。 */
export function diffPaths(a: unknown, b: unknown, at = ''): string[] {
  const s = (x: unknown) => JSON.stringify(x) ?? 'undefined';
  const isObj = (x: unknown): x is Record<string, unknown> => x !== null && typeof x === 'object' && !Array.isArray(x);
  if (isObj(a) && isObj(b)) {
    const out: string[] = [];
    for (const k of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
      if (!(k in a)) out.push(`${at}${k}: added ${s(b[k]).slice(0, 80)}`);
      else if (!(k in b)) out.push(`${at}${k}: removed (was ${s(a[k]).slice(0, 80)})`);
      else out.push(...diffPaths(a[k], b[k], `${at}${k}.`));
    }
    return out;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    const out = a.length !== b.length ? [`${at.slice(0, -1)}: list length ${a.length} -> ${b.length}`] : [];
    for (let i = 0; i < Math.min(a.length, b.length); i++) out.push(...diffPaths(a[i], b[i], `${at}[${i}].`));
    return out;
  }
  return s(a) === s(b) ? [] : [`${at.slice(0, -1)}: ${s(a)} -> ${s(b)}`];
}

/** SDK v3 の例外をエミュレータの判定に。サービスが答えていない（接続失敗など）なら undefined。 */
export function serviceError(e: any): { code: string; message: string; status: number } | undefined {
  const status = e?.$metadata?.httpStatusCode;
  if (typeof status !== 'number') return undefined;
  return { code: String(e.Code ?? e.name ?? status), message: String(e.message ?? ''), status };
}

export const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v));
