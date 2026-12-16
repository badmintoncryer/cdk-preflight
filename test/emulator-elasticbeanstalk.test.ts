// emulator-sweep の Elastic Beanstalk マッパー（scripts/emulator/elasticbeanstalk.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  Catalog, elasticbeanstalk, localize, localizePlatform, localizeStack, mapOption, mapResource, optionsView, rerandomize,
  resolveValue, toApiInput, valueSamples,
} from '../scripts/emulator/elasticbeanstalk';
import { MapperError } from '../scripts/emulator/family';

const NS = 'AWS::ElasticBeanstalk::';
const PA = 'arn:aws:elasticbeanstalk:ap-northeast-1::platform/Node.js 22 running on 64bit Amazon Linux 2023/6.11.9';
const CATALOG: Catalog = {
  platformArns: [
    'arn:aws:elasticbeanstalk:us-east-1::platform/Node.js 22 running on 64bit Amazon Linux 2023/6.6.0',
    'arn:aws:elasticbeanstalk:us-east-1::platform/Node.js 22 running on 64bit Amazon Linux 2023/6.7.0',
    'arn:aws:elasticbeanstalk:us-east-1::platform/IIS 10.0 running on 64bit Windows Server Core 2025/2.20.0',
  ],
  solutionStacks: ['64bit Amazon Linux 2023 v6.7.0 running Node.js 22', '64bit Amazon Linux 2023 v6.10.0 running Node.js 20'],
};

describe('emulator-sweep Elastic Beanstalk mapper', () => {
  test('option values become strings; unknown option fields are mapper errors', () => {
    expect(mapOption({ Namespace: 'aws:autoscaling:asg', OptionName: 'MinSize', Value: 2 }, 'o')).toEqual({ Namespace: 'aws:autoscaling:asg', OptionName: 'MinSize', Value: '2' });
    expect(mapOption({ Namespace: 'n', OptionName: 'o', Value: true }, 'o').Value).toBe('true');
    expect(() => mapOption({ Namespace: 'n', OptionName: 'o', Bogus: 1 }, 'o')).toThrow(/unhandled fields in o: Bogus/);
    expect(() => mapOption({ Namespace: { Ref: 'X' }, OptionName: 'o' }, 'o')).toThrow(MapperError);
  });

  test('registry-schema fields only, typed lifecycle leaves, generated names', () => {
    const app = mapResource(`${NS}Application`, {
      ResourceLifecycleConfig: { ServiceRole: 'arn:aws:iam::1:role/r', VersionLifecycleConfig: { MaxCountRule: { Enabled: 'true', MaxCount: '10' } } },
    }, 'App');
    expect(app.input.ApplicationName).toBe('cdkpf-app-gen');
    expect((app.input.ResourceLifecycleConfig as any).VersionLifecycleConfig.MaxCountRule).toEqual({ Enabled: true, MaxCount: 10 });
    expect(() => mapResource(`${NS}Application`, { Tags: [] }, 'App')).toThrow(/unhandled fields in App: Tags/);
    expect(() => mapResource(`${NS}Application`, { ResourceLifecycleConfig: { VersionLifecycleConfig: { MaxCountRule: { Nope: 1 } } } }, 'App'))
      .toThrow(/MaxCountRule: Nope/);
    expect(() => mapResource(`${NS}ConfigurationTemplate`, { PlatformArn: PA }, 'T')).toThrow(/ApplicationName is required/);
  });

  test('templates reference the application by name; the platform moves to us-east-1', () => {
    const api = toApiInput({
      Resources: {
        T1: { Type: `${NS}ConfigurationTemplate`, Properties: { ApplicationName: { Ref: 'App' }, PlatformArn: PA, OptionSettings: [] } },
        App: { Type: `${NS}Application`, Properties: {} },
      },
    });
    expect(api.calls.map((c) => c.logicalId)).toEqual(['App', 'T1']);
    expect(api.calls[1].input.ApplicationName).toBe('cdkpf-app-gen');
    expect(api.calls[1].input.TemplateName).toBe('cdkpf-t1-gen');
    expect(String(api.calls[1].input.PlatformArn)).toMatch(/^arn:aws:elasticbeanstalk:us-east-1::platform\//);
    expect(api.externalApplications).toEqual([]);
  });

  test('an application name the template does not define is account state', () => {
    const api = toApiInput({ Resources: { T: { Type: `${NS}ConfigurationTemplate`, Properties: { ApplicationName: 'other', SolutionStackName: 's' } } } });
    expect(api.externalApplications).toEqual(['other']);
  });

  test('other resource types and unsupported intrinsics are mapper errors', () => {
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' } } })).toThrow(/unsupported resources/);
    expect(() => resolveValue({ 'Fn::GetAtt': ['E', 'EndpointURL'] }, { E: { Type: `${NS}Environment` } }, 'x')).toThrow(MapperError);
    expect(resolveValue({ 'Fn::Sub': 'arn:aws:iam::${AWS::AccountId}:role/r' }, {}, 'x')).toBe('arn:aws:iam::000000000000:role/r');
    expect(resolveValue({ 'Fn::Join': ['-', ['a', { Ref: 'AWS::Region' }]] }, {}, 'x')).toBe('a-us-east-1');
  });

  test('platforms and solution stacks are localized to the newest version of the same branch', () => {
    expect(localizePlatform('arn:aws:elasticbeanstalk:us-east-1::platform/Node.js 22 running on 64bit Amazon Linux 2023/6.11.9', CATALOG))
      .toBe('arn:aws:elasticbeanstalk:us-east-1::platform/Node.js 22 running on 64bit Amazon Linux 2023/6.7.0');
    expect(localizePlatform('arn:aws:elasticbeanstalk:us-east-1::platform/Nope/1.0.0', CATALOG)).toBe('arn:aws:elasticbeanstalk:us-east-1::platform/Nope/1.0.0');
    expect(localizeStack('64bit Amazon Linux 2023 v6.11.9 running Node.js 22', CATALOG)).toBe('64bit Amazon Linux 2023 v6.7.0 running Node.js 22');
    expect(localizeStack('64bit Amazon Linux 2023 v6.11.9 running Node.js 18', CATALOG)).toBe('64bit Amazon Linux 2023 v6.11.9 running Node.js 18');
  });

  test('names are re-randomized per call, consistently across references', () => {
    expect(rerandomize('cdkpf-app-gen')).toMatch(/^[a-z]{5}-[a-z]{3}-[a-z]{3}$/);
    const api = toApiInput({
      Resources: {
        App: { Type: `${NS}Application`, Properties: { ApplicationName: 'my-app' } },
        T1: { Type: `${NS}ConfigurationTemplate`, Properties: { ApplicationName: { Ref: 'App' }, PlatformArn: PA } },
      },
    });
    const l = localize(api, CATALOG, (n) => `${n}-x`);
    expect(l.calls[0].input.ApplicationName).toBe('my-app-x');
    expect(l.calls[1].input.ApplicationName).toBe('my-app-x');
    expect(l.calls[1].input.TemplateName).toBe('cdkpf-t1-gen-x');
  });

  test('the read-back matches options by namespace and name, ResourceName only when sent', () => {
    const got = [{ ResourceName: 'AWSEBAutoScalingGroup', Namespace: 'aws:autoscaling:asg', OptionName: 'MinSize', Value: '2' }];
    expect(optionsView([{ Namespace: 'aws:autoscaling:asg', OptionName: 'MinSize', Value: '2' }], got)[0].Value).toBe('2');
    expect(optionsView([{ Namespace: 'aws:autoscaling:asg', OptionName: 'MinSize', ResourceName: 'X', Value: '2' }], got)[0]).toEqual({});
  });

  test('value samples cover numbers, booleans and durations', () => {
    expect(valueSamples('4')).toEqual(expect.arrayContaining(['3', '5', '0', '-1', 'abc', '4.5']));
    expect(valueSamples('true')).toEqual(expect.arrayContaining(['false', 'TRUE', 'yes']));
    expect(valueSamples('PT30M')).toEqual(expect.arrayContaining(['PT5M', 'PT4M59S', 'PT1H1S']));
    expect(valueSamples('x')).not.toContain('x');
  });

  test('every Elastic Beanstalk pass and fail fixture maps, and mutants stay mappable', () => {
    const dir = path.join(__dirname, '..', 'rules', 'elasticbeanstalk');
    let n = 0;
    for (const rule of fs.readdirSync(dir)) {
      const tdir = path.join(dir, rule, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(tdir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(tdir, 'fail.template.json'), 'utf8'));
      expect(() => elasticbeanstalk.toApiInput(pass)).not.toThrow();
      expect(() => elasticbeanstalk.toApiInput(fail)).not.toThrow();
      for (const [, m] of elasticbeanstalk.mutants(rule, pass, fail)) {
        try { elasticbeanstalk.toApiInput(m); n++; } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
    }
    expect(n).toBeGreaterThan(100);
  });
});
