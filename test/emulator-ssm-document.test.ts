// emulator-sweep の SSM ドキュメント マッパー（scripts/emulator/ssm-document.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
// eslint-disable-next-line import/no-extraneous-dependencies
import * as YAML from 'yaml';
import { MapperError } from '../scripts/emulator/family';
import { BASES, GENERATED_NAME as DOC_GENERATED, serializeContent, ssmDocument } from '../scripts/emulator/ssm-document';

const DT = 'AWS::SSM::Document';
const doc = (props: unknown) => ({ Resources: { D: { Type: DT, Properties: props } } });
const CMD = { schemaVersion: '2.2', description: 'd', mainSteps: [{ action: 'aws:runShellScript', name: 'run', inputs: { runCommand: ['echo'] } }] };

describe('emulator-sweep SSM document mapper', () => {
  test('object content is serialized in the document format; strings are sent as written', () => {
    expect(serializeContent(CMD, undefined, 'c')).toBe(JSON.stringify(CMD));
    expect(serializeContent(CMD, 'JSON', 'c')).toBe(JSON.stringify(CMD));
    expect(YAML.parse(serializeContent(CMD, 'YAML', 'c'))).toEqual(CMD);
    expect(serializeContent('schemaVersion: 2.2', 'JSON', 'c')).toBe('schemaVersion: 2.2');
    expect(() => serializeContent({ a: { Ref: 'X' } }, 'JSON', 'c')).toThrow(MapperError);
  });

  test('fields keep their names, the name is generated when omitted, unknown fields and Attachments are errors', () => {
    const t = doc({ Content: CMD, DocumentType: 'Command', VersionName: 'v1', TargetType: '/', Requires: [{ Name: 'X', Version: '1' }], Tags: [{ Key: 'k', Value: 'v' }], UpdateMethod: 'NewVersion' });
    expect(ssmDocument.toApiInput(t)).toEqual({
      Name: DOC_GENERATED,
      Content: JSON.stringify(CMD),
      DocumentType: 'Command',
      VersionName: 'v1',
      TargetType: '/',
      Requires: [{ Name: 'X', Version: '1' }],
      Tags: [{ Key: 'k', Value: 'v' }],
    });
    expect((ssmDocument.toApiInput(doc({ Content: CMD, Name: 'n' })) as any).Name).toBe('n');
    expect(() => ssmDocument.toApiInput(doc({ Content: CMD, Attachments: [] }))).toThrow(MapperError);
    expect(() => ssmDocument.toApiInput(doc({ Content: CMD, Foo: 1 }))).toThrow(MapperError);
    expect(() => ssmDocument.toApiInput(doc({ DocumentType: 'Command' }))).toThrow(MapperError);
  });

  test('templates of every target rule map, and mutants cover every document type', () => {
    const dir = path.join(__dirname, '..', 'rules', 'ssm');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-ssm-document-'));
    expect(ids.length).toBeGreaterThanOrEqual(3);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => ssmDocument.toApiInput(read(k))).not.toThrow();
      for (const [, t] of ssmDocument.mutants(id, read('pass'), read('fail'))) seen.push(ssmDocument.toApiInput(t));
    }
    for (const b of Object.values(BASES)) expect(seen.some((s) => s.DocumentType === b.DocumentType)).toBe(true);
    expect(seen.some((s) => s.DocumentType === 'Policy' && s.Content.includes('"schemaVersion":"2.2"'))).toBe(true);
    expect(seen.some((s) => s.Name === 'awsx')).toBe(true);
  });
});
