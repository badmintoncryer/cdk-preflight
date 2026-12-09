// emulator-sweep の SSM パラメータ マッパー（scripts/emulator/ssm-parameter.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import { GENERATED_NAME, mapProperties, roundTrip, ssmParameter, targetOf } from '../scripts/emulator/ssm-parameter';

const PT = 'AWS::SSM::Parameter';
const param = (props: unknown, extra: Record<string, unknown> = {}) => ({ Resources: { P: { Type: PT, Properties: props }, ...extra } });

describe('emulator-sweep SSM parameter mapper', () => {
  test('every field keeps its name, Tags become a Key/Value list, Policies stay a string', () => {
    expect(mapProperties({
      Name: '/a/b',
      Type: 'String',
      Value: 'v',
      Tier: 'Advanced',
      AllowedPattern: '^v$',
      DataType: 'text',
      Description: 'd',
      Policies: '[{"Type":"Expiration"}]',
      Tags: { k: 'v', k2: '' },
    })).toEqual({
      Name: '/a/b',
      Type: 'String',
      Value: 'v',
      Tier: 'Advanced',
      AllowedPattern: '^v$',
      DataType: 'text',
      Description: 'd',
      Policies: '[{"Type":"Expiration"}]',
      Tags: [{ Key: 'k', Value: 'v' }, { Key: 'k2', Value: '' }],
    });
  });

  test('an omitted or stack-derived name becomes a generated one; other intrinsics are errors', () => {
    expect(mapProperties({ Type: 'String', Value: 'v' }).Name).toBe(GENERATED_NAME);
    const join = { 'Fn::Join': ['', ['/cdkpf/', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }]] };
    expect(mapProperties({ Type: 'String', Value: 'v', Name: join }).Name).toBe(GENERATED_NAME);
    expect(mapProperties({ Type: 'String', Value: 'v', Name: { 'Fn::Sub': '/x/${AWS::StackName}' } }).Name).toBe(GENERATED_NAME);
    expect(() => mapProperties({ Type: 'String', Value: 'v', Name: { 'Fn::Sub': '/x/${Other}' } })).toThrow(MapperError);
    expect(() => mapProperties({ Type: 'String', Value: { Ref: 'X' } })).toThrow(MapperError);
  });

  test('unknown fields and other resources are errors, never dropped; several parameters are all sent', () => {
    expect(() => mapProperties({ Type: 'String', Value: 'v', Overwrite: true })).toThrow(MapperError);
    expect(() => mapProperties({ Type: 'String', Value: 'v', Tags: [{ Key: 'k', Value: 'v' }] })).toThrow(MapperError);
    expect(() => ssmParameter.toApiInput(param({ Type: 'String', Value: 'v' }, { Q: { Type: 'AWS::SQS::Queue' } }))).toThrow(MapperError);
    const two = param({ Type: 'String', Value: 'v' }, { P2: { Type: PT, Properties: { Type: 'String', Value: 'w' } } });
    expect(Object.keys(ssmParameter.toApiInput(two) as object)).toEqual(['P', 'P2']);
    expect(targetOf(two)).toBe('P');
  });

  test('round trip compares policies as JSON, tags as a set, and lets Intelligent-Tiering come back as a tier', () => {
    const sent = { Name: '/a', Type: 'String', Value: 'v', Tier: 'Intelligent-Tiering', Policies: '[{"Type":"Expiration","Version":"1.0"}]', Tags: [{ Key: 'a', Value: '1' }, { Key: 'b', Value: '2' }] };
    const got = {
      parameter: { Name: '/a', Type: 'String', Value: 'v' },
      meta: { Tier: 'Advanced', Policies: [{ PolicyText: '{"Version":"1.0","Type":"Expiration"}' }] },
      tags: [{ Key: 'b', Value: '2' }, { Key: 'a', Value: '1' }],
    };
    expect(roundTrip(sent, got)).toEqual([]);
    expect(roundTrip({ ...sent, Value: 'x' }, got)).toHaveLength(1);
    expect(roundTrip(sent, { ...got, meta: { ...got.meta, Policies: [] } })).toHaveLength(1);
  });

  test('templates of every target rule map, and mutants reach the boundaries', () => {
    const dir = path.join(__dirname, '..', 'rules', 'ssm');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-ssm-parameter-'));
    expect(ids.length).toBeGreaterThanOrEqual(5);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => ssmParameter.toApiInput(read(k))).not.toThrow();
      for (const [, t] of ssmParameter.mutants(id, read('pass'), read('fail'))) seen.push(...Object.values(ssmParameter.toApiInput(t) as object));
    }
    const has = (pred: (c: any) => boolean) => seen.some(pred);
    for (const n of [4096, 4097, 8192, 8193]) expect(has((c) => typeof c.Value === 'string' && c.Value.length === n && c.Tier === 'Standard')).toBe(true);
    expect(has((c) => c.Value === '')).toBe(true);
    expect(has((c) => c.Name === 'cdkpf/a')).toBe(true);
    expect(has((c) => Array.isArray(c.Tags) && c.Tags.some((t: any) => t.Key.length === 129))).toBe(true);
    expect(has((c) => c.DataType === 'aws:ec2:image' && c.Type === 'StringList')).toBe(true);
  });
});
