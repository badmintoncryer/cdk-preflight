// emulator-sweep の CodeStar Notifications マッパー（scripts/emulator/codestarnotifications.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { codestarnotifications, fill, roundTripView, toApiInput } from '../scripts/emulator/codestarnotifications';
import { MapperError } from '../scripts/emulator/family';

const RULE = 'AWS::CodeStarNotifications::NotificationRule';
const t = (resources: Record<string, unknown>) => ({ Resources: resources });
const BASE = { Name: 'n', DetailType: 'BASIC', EventTypeIds: ['codebuild-project-build-state-succeeded'] };

describe('emulator-sweep CodeStar Notifications mapper', () => {
  test('a rule keeps its field names; the template account becomes the emulator account', () => {
    const m = toApiInput(t({
      R: {
        Type: RULE,
        Properties: {
          ...BASE,
          Status: 'DISABLED',
          Tags: { k: 'v' },
          Resource: 'arn:aws:codebuild:us-east-1:123456789012:project/p',
          Targets: [{ TargetType: 'SNS', TargetAddress: 'arn:aws:sns:us-east-1:123456789012:t' }],
        },
      },
    }));
    expect(m).toEqual({
      standIns: [],
      calls: [{
        id: 'R',
        input: {
          ...BASE,
          Status: 'DISABLED',
          Tags: { k: 'v' },
          Resource: 'arn:aws:codebuild:us-east-1:000000000000:project/p',
          Targets: [{ TargetType: 'SNS', TargetAddress: 'arn:aws:sns:us-east-1:000000000000:t' }],
        },
      }],
    });
  });

  test('references become stand-ins: GetAtt Arn, Fn::Sub with a Ref, Ref of a topic is its ARN', () => {
    const m = toApiInput(t({
      P: { Type: 'AWS::CodeBuild::Project', Properties: { Name: 'proj' } },
      A: { Type: 'AWS::CodeDeploy::Application', Properties: { ComputePlatform: 'Lambda' } },
      T: { Type: 'AWS::SNS::Topic', Properties: { FifoTopic: true } },
      TP: { Type: 'AWS::SNS::TopicPolicy', Properties: {} },
      R1: { Type: RULE, Properties: { ...BASE, Resource: { 'Fn::GetAtt': ['P', 'Arn'] }, Targets: [{ TargetType: 'SNS', TargetAddress: { Ref: 'T' } }] } },
      R2: {
        Type: RULE,
        Properties: {
          ...BASE,
          Resource: { 'Fn::Sub': 'arn:${AWS::Partition}:codedeploy:${AWS::Region}:${AWS::AccountId}:application:${A}' },
          Targets: [{ TargetType: 'SNS', TargetAddress: { 'Fn::GetAtt': ['T', 'TopicArn'] } }],
        },
      },
    }));
    expect(m.standIns).toEqual([
      { id: 'A', kind: 'codedeploy', computePlatform: 'Lambda' },
      { id: 'P', kind: 'codebuild', name: 'proj' },
      { id: 'T', kind: 'topic', fifo: true },
    ]);
    expect(m.calls[0].input.Resource).toBe('{{arn:P}}');
    expect(m.calls[1].input.Resource).toBe('arn:aws:codedeploy:us-east-1:000000000000:application:{{ref:A}}');
    expect(m.calls[1].input.Targets[0].TargetAddress).toBe('{{arn:T}}');
    expect(fill(m.calls[1].input, { A: { ref: 'app-1', arn: 'x' }, T: { ref: 'arn:t', arn: 'arn:t' } }).Resource)
      .toBe('arn:aws:codedeploy:us-east-1:000000000000:application:app-1');
  });

  test('unknown fields, write-only top-level fields, unsupported intrinsics and other resources are mapper errors', () => {
    const r = (p: Record<string, unknown>) => t({ R: { Type: RULE, Properties: { ...BASE, Resource: 'arn:aws:codebuild:us-east-1:123456789012:project/p', Targets: [], ...p } } });
    expect(() => toApiInput(r({ EventTypeId: 'x' }))).toThrow(MapperError);
    expect(() => toApiInput(r({ TargetAddress: 'x' }))).toThrow(MapperError);
    expect(() => toApiInput(r({ CreatedBy: 'x' }))).toThrow(MapperError);
    expect(() => toApiInput(r({ Bogus: 1 }))).toThrow(MapperError);
    expect(() => toApiInput(r({ Targets: [{ TargetType: 'SNS', TargetAddress: 'a', Extra: 1 }] }))).toThrow(MapperError);
    expect(() => toApiInput(r({ Resource: { 'Fn::ImportValue': 'x' } }))).toThrow(MapperError);
    expect(() => toApiInput(r({ Name: { Ref: 'P' } }))).toThrow(MapperError);
    expect(() => toApiInput(r({ Resource: { 'Fn::GetAtt': ['Q', 'Arn'] } }))).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { ...r({}).Resources, Q: { Type: 'AWS::Lambda::Function' } } })).toThrow(MapperError);
    expect(() => toApiInput(t({ Q: { Type: 'AWS::SNS::Topic' } }))).toThrow(MapperError);
  });

  test('the round trip compares event types and targets as sets', () => {
    expect(roundTripView({ Name: 'n', EventTypeIds: ['b', 'a', 'a'], Targets: [{ TargetType: 'SNS', TargetAddress: 'x' }, { TargetType: 'SNS', TargetAddress: 'x' }] }))
      .toEqual({ Name: 'n', EventTypeIds: ['a', 'b'], Targets: ['SNS|x'] });
  });

  test('mutants of every rule pass template map without errors other than MapperError, and the selection is the codestar rules', () => {
    const root = path.join(__dirname, '..', 'rules', 'codestarnotifications');
    const ids = fs.readdirSync(root).filter((d) => d.startsWith('pf-'));
    expect(codestarnotifications.selectRules([...ids, 'pf-sns-x'])).toEqual([...ids].sort());
    for (const id of ids) {
      if (codestarnotifications.notApplicable?.[id]) continue;
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(root, id, 'templates', `${k}.template.json`), 'utf8'));
      const pass = read('pass');
      expect(() => toApiInput(pass)).not.toThrow();
      let n = 0;
      for (const [, m] of codestarnotifications.mutants(id, pass, read('fail'))) {
        try { toApiInput(m); n++; } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
      expect(n).toBeGreaterThan(50);
    }
  });
});
