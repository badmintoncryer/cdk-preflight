// emulator-sweep の Transcribe マッパー（scripts/emulator/transcribe.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  CATEGORY, FILTER, fill, MEDICAL, roundTripView, s3Location, toApiInput, transcribe, VOCABULARY,
} from '../scripts/emulator/transcribe';

const t = (resources: Record<string, unknown>) => ({ Resources: resources });

describe('emulator-sweep Transcribe mapper', () => {
  test('the four types keep their field names; StackName and the template account are replaced', () => {
    const m = toApiInput(t({
      V: { Type: VOCABULARY, Properties: { VocabularyName: { 'Fn::Sub': '${AWS::StackName}-v' }, LanguageCode: 'en-US', Phrases: ['cdkpf'], Tags: [{ Key: 'k', Value: 'v' }] } },
      F: { Type: FILTER, Properties: { VocabularyFilterName: 'f', LanguageCode: 'en-US', Words: ['x'], DataAccessRoleArn: 'arn:aws:iam::123456789012:role/r' } },
      M: { Type: MEDICAL, Properties: { VocabularyName: 'm', LanguageCode: 'en-US', VocabularyFileUri: { 'Fn::Sub': 's3://${B}/v.txt' } } },
      C: { Type: CATEGORY, Properties: { CategoryName: 'c', InputType: 'POST_CALL', Rules: [{ NonTalkTimeFilter: { Threshold: '1000', Negate: 'true', AbsoluteTimeRange: { First: 5 } } }] } },
      B: { Type: 'AWS::S3::Bucket' },
    }));
    expect(m.buckets).toEqual(['B']);
    expect(m.roles).toEqual([]);
    expect(m.calls.map((c) => c.id)).toEqual(['C', 'F', 'M', 'V']);
    expect(m.calls[3].input).toEqual({ VocabularyName: 'cdkpf-emu-v', LanguageCode: 'en-US', Phrases: ['cdkpf'], Tags: [{ Key: 'k', Value: 'v' }] });
    expect(m.calls[1].input.DataAccessRoleArn).toBe('arn:aws:iam::000000000000:role/r');
    expect(fill(m.calls[2].input).VocabularyFileUri).toBe('s3://cdkpf-tr-b/v.txt');
    expect(m.calls[0].input.Rules).toEqual([{ NonTalkTimeFilter: { Threshold: 1000, Negate: true, AbsoluteTimeRange: { First: 5 } } }]);
  });

  test('a role reference becomes a stand-in role', () => {
    const m = toApiInput(t({
      R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Statement: [] } } },
      V: { Type: VOCABULARY, Properties: { VocabularyName: 'v', LanguageCode: 'en-US', Phrases: ['x'], DataAccessRoleArn: { 'Fn::GetAtt': ['R', 'Arn'] } } },
    }));
    expect(m.roles).toEqual([{ id: 'R', trust: { Statement: [] } }]);
    expect(fill(m.calls[0].input).DataAccessRoleArn).toBe('arn:aws:iam::000000000000:role/cdkpf-tr-r');
  });

  test('an empty Tags list is not sent, as the CloudFormation handler does', () => {
    const m = toApiInput(t({ V: { Type: VOCABULARY, Properties: { VocabularyName: 'v', LanguageCode: 'en-US', Phrases: ['x'], Tags: [] } } }));
    expect(m.calls[0].input).toEqual({ VocabularyName: 'v', LanguageCode: 'en-US', Phrases: ['x'] });
  });

  test('unknown fields, a Rule without exactly one filter, jobs and unsupported intrinsics are mapper errors', () => {
    const v = (p: Record<string, unknown>) => t({ V: { Type: VOCABULARY, Properties: { VocabularyName: 'v', LanguageCode: 'en-US', ...p } } });
    const c = (rules: unknown) => t({ C: { Type: CATEGORY, Properties: { CategoryName: 'c', Rules: rules } } });
    expect(() => toApiInput(v({ Bogus: 1 }))).toThrow(MapperError);
    expect(() => toApiInput(v({ Phrases: [{ Ref: 'X' }] }))).toThrow(MapperError);
    expect(() => toApiInput(v({ VocabularyFileUri: { 'Fn::ImportValue': 'x' } }))).toThrow(MapperError);
    expect(() => toApiInput(v({ DataAccessRoleArn: { 'Fn::GetAtt': ['Q', 'Arn'] } }))).toThrow(MapperError);
    expect(() => toApiInput(c([{}]))).toThrow(MapperError);
    expect(() => toApiInput(c([{ NonTalkTimeFilter: {}, SentimentFilter: { Sentiments: ['POSITIVE'] } }]))).toThrow(MapperError);
    expect(() => toApiInput(c([{ NonTalkTimeFilter: { Bogus: 1 } }]))).toThrow(MapperError);
    expect(() => toApiInput(c([{ NonTalkTimeFilter: { AbsoluteTimeRange: { StartPercentage: 1 } } }]))).toThrow(MapperError);
    expect(() => toApiInput(t({ J: { Type: 'AWS::Transcribe::TranscriptionJob', Properties: {} } }))).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { ...v({ Phrases: ['x'] }).Resources, Q: { Type: 'AWS::Lambda::Function' } } })).toThrow(MapperError);
  });

  test('S3 locations of the three URI styles, and the round-trip view drops what Get does not return', () => {
    expect(s3Location('s3://b/k/v.txt')).toEqual(['b', 'k/v.txt']);
    expect(s3Location('https://b.s3.us-east-1.amazonaws.com/v.txt')).toEqual(['b', 'v.txt']);
    expect(s3Location('https://s3.amazonaws.com/b/v.txt')).toEqual(['b', 'v.txt']);
    expect(s3Location('not-a-uri')).toBeUndefined();
    expect(roundTripView(VOCABULARY, { VocabularyName: 'v', LanguageCode: 'en-US', Phrases: ['x'], Tags: [{ Key: 'k', Value: 'v' }] }))
      .toEqual({ VocabularyName: 'v', LanguageCode: 'en-US', Tags: { k: 'v' } });
  });

  test('mutants of every rule pass template map without errors other than MapperError, and cover all four types between them', () => {
    const root = path.join(__dirname, '..', 'rules', 'transcribe');
    const ids = fs.readdirSync(root).filter((d) => d.startsWith('pf-'));
    expect(transcribe.selectRules([...ids, 'pf-sns-x'])).toEqual([...ids].sort());
    const types = new Set<string>();
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(root, id, 'templates', `${k}.template.json`), 'utf8'));
      const pass = read('pass');
      expect(() => toApiInput(pass)).not.toThrow();
      expect(() => toApiInput(read('fail'))).not.toThrow();
      let n = 0;
      for (const [, m] of transcribe.mutants(id, pass, read('fail'))) {
        try {
          for (const c of toApiInput(m).calls) types.add(c.type);
          n++;
        } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
      expect(n).toBeGreaterThan(100);
    }
    // the two rules share one pass template, so the other types are split between them
    expect([...types].sort()).toEqual([CATEGORY, MEDICAL, VOCABULARY, FILTER].sort());
  });
});
