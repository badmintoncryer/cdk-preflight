// emulator-sweep の Amazon Managed Service for Prometheus マッパー（scripts/emulator/aps.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { aps, kvMap, localizeAccounts, mapResource, resolveValue, toApiInput, wsToken } from '../scripts/emulator/aps';
import { MapperError } from '../scripts/emulator/family';

const NS = 'AWS::APS::';
const WS = { Type: `${NS}Workspace`, Properties: { Alias: 'w' } };

describe('emulator-sweep APS mapper', () => {
  test('a workspace splits into create, configuration, alert manager and logging calls', () => {
    const c = mapResource(`${NS}Workspace`, {
      Alias: 'w',
      Tags: [{ Key: 'k', Value: 'v' }],
      WorkspaceConfiguration: { RetentionPeriodInDays: 30, LimitsPerLabelSets: [{ LabelSet: [{ Name: '__name__', Value: 'm' }], Limits: { MaxSeries: 10 } }] },
      AlertManagerDefinition: 'alertmanager_config: |\n  route:\n    receiver: r\n',
      LoggingConfiguration: { LogGroupArn: { 'Fn::Sub': 'arn:aws:logs:us-east-1:${AWS::AccountId}:log-group:g:*' } },
      QueryLoggingConfiguration: { Destinations: [{ CloudWatchLogs: { LogGroupArn: 'arn:aws:logs:us-east-1:123456789012:log-group:g:*' }, Filters: { QspThreshold: 1000 } }] },
    }, 'Ws') as any;
    expect(c.kind).toBe('workspace');
    expect(c.input.create).toEqual({ alias: 'w', tags: { k: 'v' } });
    expect(c.input.configuration).toEqual({ retentionPeriodInDays: 30, limitsPerLabelSet: [{ labelSet: { __name__: 'm' }, limits: { maxSeries: 10 } }] });
    expect(c.input.alertManager).toMatch(/^alertmanager_config/);
    expect(c.input.logging).toEqual({ logGroupArn: 'arn:aws:logs:us-east-1:000000000000:log-group:g:*' });
    expect(c.input.queryLogging.destinations[0]).toEqual({
      cloudWatchLogs: { logGroupArn: 'arn:aws:logs:us-east-1:000000000000:log-group:g:*' }, filters: { qspThreshold: 1000 },
    });
  });

  test('an empty WorkspaceConfiguration or LoggingConfiguration is not sent, as the handler does not call the API', () => {
    const c = mapResource(`${NS}Workspace`, { Alias: 'w', WorkspaceConfiguration: {}, LoggingConfiguration: {} }, 'Ws') as any;
    expect(c.input.configuration).toBeUndefined();
    expect(c.input.logging).toBeUndefined();
    expect(() => mapResource(`${NS}AnomalyDetector`, { Alias: 'a', Configuration: {} }, 'Ad')).toThrow(/no Workspace/);
  });

  test('unknown fields and duplicate map keys are mapper errors', () => {
    expect(() => mapResource(`${NS}Workspace`, { Bogus: 1 }, 'W')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Workspace`, { LoggingConfiguration: { LogGroupArn: 'x', Nope: 1 } }, 'W')).toThrow(/unhandled fields in W\.LoggingConfiguration: Nope/);
    expect(() => kvMap([{ Key: 'a', Value: '1' }, { Key: 'a', Value: '2' }], 'Tags')).toThrow(/duplicate Key/);
    expect(() => toApiInput({ Resources: { S: { Type: `${NS}Scraper`, Properties: {} } } })).toThrow(/unsupported resources/);
  });

  test('workspace references become tokens; the template account becomes the emulator one, 000000000000 a foreign one', () => {
    const resources = { Ws: WS };
    expect(resolveValue({ 'Fn::GetAtt': ['Ws', 'Arn'] }, resources, 'x')).toBe(wsToken('Ws', 'Arn'));
    expect(resolveValue({ Ref: 'Ws' }, resources, 'x')).toBe(wsToken('Ws', 'Arn'));
    expect(localizeAccounts('arn:aws:sns:us-east-1:000000000000:t arn:aws:sns:us-east-1:123456789012:t'))
      .toBe('arn:aws:sns:us-east-1:999999999999:t arn:aws:sns:us-east-1:000000000000:t');
    const api = toApiInput({
      Resources: {
        Ws: WS,
        Ad: { Type: `${NS}AnomalyDetector`, Properties: { Workspace: { 'Fn::GetAtt': ['Ws', 'Arn'] }, Alias: 'a', Configuration: { RandomCutForest: { Query: 'avg(up)', IgnoreNearExpectedFromAbove: { Ratio: 0.5 } } }, MissingDataAction: { Skip: true }, Labels: [{ Key: 'k', Value: 'v' }] } },
        Ns: { Type: `${NS}RuleGroupsNamespace`, Properties: { Workspace: { 'Fn::GetAtt': ['Ws', 'Arn'] }, Name: 'n', Data: 'groups: []' } },
      },
    });
    expect(api.calls.map((c) => c.logicalId)).toEqual(['Ws', 'Ns', 'Ad']);
    expect(api.calls[2].input).toEqual({
      workspaceId: wsToken('Ws', 'WorkspaceId'),
      alias: 'a',
      missingDataAction: { skip: true },
      labels: { k: 'v' },
      configuration: { randomCutForest: { query: 'avg(up)', ignoreNearExpectedFromAbove: { ratio: 0.5 } } },
    });
  });

  test('a literal workspace ARN outside the template gets a stand-in, also inside the policy text', () => {
    const arn = 'arn:aws:aps:us-east-1:123456789012:workspace/ws-abc123';
    const api = toApiInput({
      Resources: {
        Rp: { Type: `${NS}ResourcePolicy`, Properties: { WorkspaceArn: arn, PolicyDocument: JSON.stringify({ Statement: [{ Resource: arn }] }) } },
      },
    });
    expect(Object.values(api.standIns)).toEqual(['__standin0']);
    expect(api.calls[0].input.workspaceId).toBe(wsToken('__standin0', 'WorkspaceId'));
    expect(api.calls[0].input.policyDocument).toContain(wsToken('__standin0', 'Arn'));
  });

  test('every template of the APS rules maps', () => {
    const root = path.join(__dirname, '..', 'rules', 'aps');
    let n = 0;
    for (const r of fs.readdirSync(root)) {
      for (const f of fs.readdirSync(path.join(root, r, 'templates'))) {
        expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(root, r, 'templates', f), 'utf8')))).not.toThrow();
        n++;
      }
    }
    expect(n).toBeGreaterThan(70);
  });

  test('mutants change one aspect and start with the two controls; policy documents are mutated inside', () => {
    const tpl = (doc: unknown) => ({
      Resources: { Ws: WS, Rp: { Type: `${NS}ResourcePolicy`, Properties: { WorkspaceArn: { 'Fn::GetAtt': ['Ws', 'Arn'] }, PolicyDocument: { 'Fn::Sub': JSON.stringify(doc) } } } },
    });
    const pass = tpl({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::${AWS::AccountId}:root' }, Action: ['aps:RemoteWrite'] }] });
    const fail = tpl({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: ['aps:RemoteWrite'] }] });
    const ms = [...aps.mutants('r', pass, fail)];
    expect(ms[0][0]).toBe('base-pass');
    expect(ms[1][0]).toBe('base-fail');
    const actions = ms.filter(([k]) => k === 'policy-action').map(([, t]) => JSON.parse(t.Resources.Rp.Properties.PolicyDocument['Fn::Sub']).Statement[0].Action);
    expect(actions).toEqual(expect.arrayContaining(['aps:*', 'aps:Bogus']));
    expect(ms.some(([k, t]) => k === 'name' && t.Resources.Ws.Properties.Alias === 'a'.repeat(101))).toBe(true);
  });
});
