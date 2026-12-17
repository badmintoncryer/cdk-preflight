// emulator-sweep の EventBridge Schemas マッパー（scripts/emulator/eventschemas.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { eventschemas, renameRegistry, toApiInput, view } from '../scripts/emulator/eventschemas';
import { MapperError } from '../scripts/emulator/family';

const t = (resources: Record<string, unknown>) => ({ Resources: resources });
const REG = { Type: 'AWS::EventSchemas::Registry', Properties: { RegistryName: 'r' } };

describe('emulator-sweep EventBridge Schemas mapper', () => {
  test('a registry keeps its field names; Tags become a map; a missing name is generated', () => {
    expect(toApiInput(t({ R: { Type: 'AWS::EventSchemas::Registry', Properties: { RegistryName: 'r', Description: 'd', Tags: [{ Key: 'k', Value: 'v' }] } } })))
      .toEqual([{ id: 'R', kind: 'registry', input: { RegistryName: 'r', Description: 'd', Tags: { k: 'v' } } }]);
    expect(toApiInput(t({ R: { Type: 'AWS::EventSchemas::Registry' } }))[0].input).toEqual({ RegistryName: 'cdkpf-R' });
  });

  test('a schema sends Content as written; Ref / GetAtt of the registry resolve', () => {
    const [, s] = toApiInput(t({
      R: REG,
      S: { Type: 'AWS::EventSchemas::Schema', Properties: { RegistryName: { 'Fn::GetAtt': ['R', 'RegistryName'] }, SchemaName: 's', Type: 'OpenApi3', Content: '{"a": 1}', Description: 'd' } },
    }));
    expect(s).toEqual({ id: 'S', kind: 'schema', input: { RegistryName: 'r', SchemaName: 's', Type: 'OpenApi3', Content: '{"a": 1}', Description: 'd' } });
    expect(view(s)).toEqual({ Type: 'OpenApi3', Content: '{"a": 1}', Description: 'd' });
    const [, p] = toApiInput(t({ R: REG, P: { Type: 'AWS::EventSchemas::RegistryPolicy', Properties: { RegistryName: 'r', Policy: { Statement: [{ Resource: { Ref: 'R' } }] } } } }));
    expect(p.input).toEqual({ RegistryName: 'r', Policy: '{"Statement":[{"Resource":"arn:aws:schemas:us-east-1:000000000000:registry/r"}]}' });
  });

  test('a discoverer resolves Fn::Sub and the template account to the emulator account; buses come first', () => {
    const calls = toApiInput(t({
      A: { Type: 'AWS::EventSchemas::Discoverer', Properties: { SourceArn: { 'Fn::Sub': 'arn:aws:events:${AWS::Region}:${AWS::AccountId}:event-bus/default' }, CrossAccount: 'false' } },
      B: { Type: 'AWS::EventSchemas::Discoverer', Properties: { SourceArn: { 'Fn::GetAtt': ['Z', 'Arn'] }, Tags: [{ Key: 'k', Value: 'v' }] } },
      C: { Type: 'AWS::EventSchemas::Discoverer', Properties: { SourceArn: 'arn:aws:events:us-west-2:123456789012:event-bus/default' } },
      Z: { Type: 'AWS::Events::EventBus', Properties: { Name: 'bus' } },
    }));
    expect(calls.map((c) => c.id)).toEqual(['Z', 'A', 'B', 'C']);
    expect(calls[1].input).toEqual({ SourceArn: 'arn:aws:events:us-east-1:000000000000:event-bus/default', CrossAccount: false });
    expect(calls[2].input).toEqual({ SourceArn: 'arn:aws:events:us-east-1:000000000000:event-bus/bus', Tags: { k: 'v' } });
    expect(calls[3].input.SourceArn).toBe('arn:aws:events:us-west-2:000000000000:event-bus/default');
  });

  test('renaming a registry carries the name to the schemas and policies that write it', () => {
    const n = renameRegistry(t({
      R: REG,
      S: { Type: 'AWS::EventSchemas::Schema', Properties: { RegistryName: 'r', Type: 'OpenApi3', Content: '{}' } },
      O: { Type: 'AWS::EventSchemas::Schema', Properties: { RegistryName: 'other', Type: 'OpenApi3', Content: '{}' } },
    }), 'R', 'x');
    expect([n.Resources.R.Properties.RegistryName, n.Resources.S.Properties.RegistryName, n.Resources.O.Properties.RegistryName]).toEqual(['x', 'x', 'other']);
  });

  test('unknown fields, read-only fields, duplicate tag keys, intrinsics it cannot resolve and other resources are errors', () => {
    const bad: Record<string, unknown>[] = [
      { R: { Type: 'AWS::EventSchemas::Registry', Properties: { RegistryName: 'r', Foo: 1 } } },
      { R: { Type: 'AWS::EventSchemas::Registry', Properties: { RegistryName: 'r', RegistryArn: 'x' } } },
      { R: { Type: 'AWS::EventSchemas::Registry', Condition: 'C', Properties: {} } },
      { R: { Type: 'AWS::EventSchemas::Registry', Properties: { Tags: [{ Key: 'k', Value: 'v' }, { Key: 'k', Value: 'w' }] } } },
      { S: { Type: 'AWS::EventSchemas::Schema', Properties: { RegistryName: 'r', Type: 'OpenApi3' } } },
      { S: { Type: 'AWS::EventSchemas::Schema', Properties: { RegistryName: 'r', Type: 'OpenApi3', Content: { a: 1 } } } },
      { S: { Type: 'AWS::EventSchemas::Schema', Properties: { RegistryName: 'r', Type: 'OpenApi3', Content: '{}', SchemaVersion: '1' } } },
      { S: { Type: 'AWS::EventSchemas::Schema', Properties: { RegistryName: { Ref: 'Nope' }, Type: 'OpenApi3', Content: '{}' } } },
      { P: { Type: 'AWS::EventSchemas::RegistryPolicy', Properties: { RegistryName: 'r', Policy: '{}' } } },
      { P: { Type: 'AWS::EventSchemas::RegistryPolicy', Properties: { RegistryName: 'r', Policy: {}, RevisionId: 'x' } } },
      { D: { Type: 'AWS::EventSchemas::Discoverer', Properties: { SourceArn: 'a', State: 'STARTED' } } },
      { D: { Type: 'AWS::EventSchemas::Discoverer', Properties: { SourceArn: 'a', CrossAccount: 'yes' } } },
      { D: { Type: 'AWS::EventSchemas::Discoverer', Properties: { SourceArn: { 'Fn::ImportValue': 'x' } } } },
      { D: { Type: 'AWS::EventSchemas::Discoverer', Properties: {} } },
      { Q: { Type: 'AWS::SQS::Queue', Properties: {} }, R: REG },
      { Z: { Type: 'AWS::Events::EventBus', Properties: { Name: 'b' } } },
      {},
    ];
    for (const b of bad) expect(() => toApiInput(t(b))).toThrow(MapperError);
  });

  test('selects only EventBridge Schemas rules', () => {
    expect(eventschemas.selectRules(['pf-eventschemas-a', 'pf-events-b', 'pf-eventschemas-c'])).toEqual(['pf-eventschemas-a', 'pf-eventschemas-c']);
  });

  test('templates of every target rule map, and mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'eventschemas');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-eventschemas-'));
    expect(ids.length).toBeGreaterThanOrEqual(4);
    const seen: any[] = [];
    let mapped = 0;
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => toApiInput(read(k))).not.toThrow();
      for (const [, m] of eventschemas.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(...toApiInput(m)); mapped++; } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
    }
    expect(mapped).toBeGreaterThan(300);
    const has = (pred: (c: any) => boolean) => seen.some(pred);
    expect(has((c) => c.kind === 'registry' && c.input.RegistryName === 'a'.repeat(65))).toBe(true);
    expect(has((c) => c.kind === 'schema' && c.input.Content.length === 100001)).toBe(true);
    expect(has((c) => c.kind === 'schema' && c.input.Type === 'JSONSchemaDraft4' && c.input.Content.includes('"openapi"'))).toBe(true);
    expect(has((c) => c.kind === 'policy' && !JSON.parse(c.input.Policy).Version)).toBe(true);
    expect(has((c) => c.kind === 'discoverer' && c.input.SourceArn.includes(':us-west-2:'))).toBe(true);
    expect(has((c) => c.kind === 'discoverer' && c.input.CrossAccount === false)).toBe(true);
  });
});
