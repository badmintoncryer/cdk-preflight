// emulator-sweep の Global Accelerator マッパー（scripts/emulator/globalaccelerator.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import { BUCKET_STANDIN, globalaccelerator, toApiInput } from '../scripts/emulator/globalaccelerator';

const t = (resources: Record<string, unknown>) => ({ Resources: resources });
const ACC = { Type: 'AWS::GlobalAccelerator::Accelerator', Properties: { Name: 'a', Enabled: false } };
const LSN = { Type: 'AWS::GlobalAccelerator::Listener', Properties: { AcceleratorArn: { Ref: 'Acc' }, Protocol: 'TCP', PortRanges: [{ FromPort: 80, ToPort: '81' }] } };

describe('emulator-sweep Global Accelerator mapper', () => {
  test('an accelerator maps to CreateAccelerator; flow logs go to UpdateAcceleratorAttributes', () => {
    expect(toApiInput(t({
      Acc: {
        Type: 'AWS::GlobalAccelerator::Accelerator',
        Properties: { Name: 'a', Enabled: 'false', IpAddressType: 'IPV4', IpAddresses: ['192.0.2.1'], Tags: [{ Key: 'k', Value: 'v' }], FlowLogsEnabled: true, FlowLogsS3Bucket: { Ref: 'B' } },
      },
      B: { Type: 'AWS::S3::Bucket' },
    }))).toEqual([{
      id: 'Acc',
      kind: 'accelerator',
      input: { Name: 'a', Enabled: false, IpAddressType: 'IPV4', IpAddresses: ['192.0.2.1'], Tags: [{ Key: 'k', Value: 'v' }] },
      attributes: { FlowLogsEnabled: true, FlowLogsS3Bucket: BUCKET_STANDIN },
    }]);
    expect(toApiInput(t({ Acc: ACC }))).toEqual([{ id: 'Acc', kind: 'accelerator', input: { Name: 'a', Enabled: false } }]);
  });

  test('listeners and endpoint groups reference their parents by Ref or GetAtt, ordered after them', () => {
    const calls = toApiInput(t({
      Eg: {
        Type: 'AWS::GlobalAccelerator::EndpointGroup',
        Properties: {
          ListenerArn: { 'Fn::GetAtt': ['Lsn', 'ListenerArn'] },
          EndpointGroupRegion: 'us-west-2',
          HealthCheckIntervalSeconds: '10',
          EndpointConfigurations: [{ EndpointId: 'arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/x/1', Weight: 10, AttachmentArn: { Ref: 'At' } }],
          PortOverrides: [{ ListenerPort: 80, EndpointPort: 8080 }],
        },
      },
      Lsn: LSN,
      Acc: ACC,
      At: { Type: 'AWS::GlobalAccelerator::CrossAccountAttachment', Properties: { Name: 'x', Principals: ['123456789012'], Resources: [{ Cidr: '203.0.113.0/24' }] } },
    }));
    expect(calls.map((c) => c.kind)).toEqual(['attachment', 'accelerator', 'listener', 'group']);
    expect(calls[1 + 1].input).toEqual({ AcceleratorArn: { __ref: 'Acc' }, Protocol: 'TCP', PortRanges: [{ FromPort: 80, ToPort: 81 }] });
    expect(calls[3].input).toEqual({
      ListenerArn: { __ref: 'Lsn' },
      EndpointGroupRegion: 'us-west-2',
      HealthCheckIntervalSeconds: 10,
      EndpointConfigurations: [{ EndpointId: 'arn:aws:elasticloadbalancing:us-west-2:000000000000:loadbalancer/app/x/1', Weight: 10, AttachmentArn: { __ref: 'At' } }],
      PortOverrides: [{ ListenerPort: 80, EndpointPort: 8080 }],
    });
    expect(calls[0].input).toEqual({ Name: 'x', Principals: ['000000000000'], Resources: [{ Cidr: '203.0.113.0/24' }] });
  });

  test('unknown fields, read-only fields, foreign references, intrinsics and other resources are errors', () => {
    const bad: Record<string, unknown>[] = [
      { Acc: { ...ACC, Properties: { Name: 'a', Foo: 1 } } },
      { Acc: { ...ACC, Properties: { Enabled: true } } },
      { Acc: { ...ACC, Properties: { Name: 'a', DnsName: 'x' } } },
      { Acc: { ...ACC, Properties: { Name: { 'Fn::Sub': 'a' } } } },
      { Acc: { ...ACC, Properties: { Name: 'a', FlowLogsS3Bucket: { Ref: 'Q' } } }, Q: { Type: 'AWS::SQS::Queue' } },
      { Acc: ACC, Lsn: { ...LSN, Properties: { ...LSN.Properties, AcceleratorArn: { Ref: 'Nope' } } } },
      { Acc: ACC, Lsn: { ...LSN, Properties: { ...LSN.Properties, AcceleratorArn: { 'Fn::GetAtt': ['Acc', 'DnsName'] } } } },
      { Acc: ACC, Lsn: { ...LSN, Properties: { ...LSN.Properties, PortRanges: [{ FromPort: 80 }] } } },
      { Acc: ACC, Lsn: { ...LSN, Properties: { ...LSN.Properties, ListenerArn: 'x' } } },
      { Acc: ACC, Lsn: LSN, Eg: { Type: 'AWS::GlobalAccelerator::EndpointGroup', Properties: { ListenerArn: { Ref: 'Acc' }, EndpointGroupRegion: 'us-west-2' } } },
      { Acc: ACC, Lsn: LSN, Eg: { Type: 'AWS::GlobalAccelerator::EndpointGroup', Properties: { ListenerArn: { Ref: 'Lsn' }, EndpointGroupRegion: 'us-west-2', PortOverrides: [{ ListenerPort: 80, Bogus: 1 }] } } },
      { At: { Type: 'AWS::GlobalAccelerator::CrossAccountAttachment', Properties: { Name: 'x', Resources: [{ Bogus: 1 }] } } },
      { B: { Type: 'AWS::S3::Bucket', Properties: { BucketName: 'b' } }, Acc: ACC },
      { Q: { Type: 'AWS::SQS::Queue', Properties: {} }, Acc: ACC },
      {},
    ];
    for (const b of bad) expect(() => toApiInput(t(b))).toThrow(MapperError);
  });

  test('selects only Global Accelerator rules', () => {
    expect(globalaccelerator.selectRules(['pf-ga-a', 'pf-s3-b', 'pf-ga-c'])).toEqual(['pf-ga-a', 'pf-ga-c']);
  });

  test('templates of every target rule map, and mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'globalaccelerator');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-ga-'));
    expect(ids.length).toBeGreaterThanOrEqual(8);
    const seen: any[] = [];
    let mapped = 0;
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => toApiInput(read(k))).not.toThrow();
      for (const [, m] of globalaccelerator.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(...toApiInput(m)); mapped++; } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
    }
    expect(mapped).toBeGreaterThan(500);
    const has = (pred: (c: any) => boolean) => seen.some(pred);
    expect(has((c) => c.kind === 'listener' && c.input.PortRanges.length === 11)).toBe(true);
    expect(has((c) => c.kind === 'group' && c.input.HealthCheckIntervalSeconds === 11)).toBe(true);
    expect(has((c) => c.kind === 'group' && c.input.EndpointConfigurations?.[0]?.Weight === 256)).toBe(true);
    expect(has((c) => c.kind === 'group' && c.input.PortOverrides?.length === 11)).toBe(true);
    expect(has((c) => c.kind === 'accelerator' && c.attributes?.FlowLogsS3Prefix === '')).toBe(true);
    expect(has((c) => c.kind === 'accelerator' && c.input.IpAddressType === 'DUAL_STACK')).toBe(true);
    expect(has((c) => c.kind === 'attachment')).toBe(true);
  });
});
