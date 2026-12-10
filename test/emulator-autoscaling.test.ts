// emulator-sweep の EC2 Auto Scaling マッパー（scripts/emulator/autoscaling.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  API_ONLY, ASG, autoscaling, HOOK, LT, order, POLICY, primaryType, SCHED, Step, toApiInput, TOKEN, view, WP,
} from '../scripts/emulator/autoscaling';
import { MapperError } from '../scripts/emulator/family';

const stepOf = (steps: Step[], id: string) => steps.find((s) => s.id === id)!;
const SSM_AMI = '{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}';
const lt = { Type: LT, Properties: { LaunchTemplateData: { ImageId: SSM_AMI, InstanceType: 't3.micro' } } };
const group = (props: Record<string, unknown> = {}) => ({
  Type: ASG,
  Properties: {
    MinSize: '0',
    MaxSize: '1',
    AvailabilityZones: ['us-east-1a'],
    LaunchTemplate: { LaunchTemplateId: { Ref: 'LT' }, Version: { 'Fn::GetAtt': ['LT', 'LatestVersionNumber'] } },
    ...props,
  },
});
const tpl = (extra: Record<string, unknown> = {}, g: Record<string, unknown> = {}) => ({ Resources: { LT: lt, G: group(g), ...extra } });

describe('emulator-sweep EC2 Auto Scaling mapper', () => {
  test('the launch template comes first, the public AMI parameter and the group references become tokens, sizes become numbers', () => {
    const t = tpl({ P: { Type: POLICY, Properties: { AutoScalingGroupName: { Ref: 'G' }, PolicyType: 'SimpleScaling', AdjustmentType: 'ChangeInCapacity', ScalingAdjustment: '1' } } });
    expect(order(t.Resources)).toEqual(['LT', 'G', 'P']);
    const steps = toApiInput(t);
    expect(stepOf(steps, 'LT')).toEqual({
      id: 'LT',
      type: LT,
      judged: false,
      input: { LaunchTemplateName: TOKEN.name('LT'), LaunchTemplateData: { ImageId: TOKEN.ssm('/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64'), InstanceType: 't3.micro' } },
    });
    expect(stepOf(steps, 'G').input).toEqual({
      AutoScalingGroupName: TOKEN.name('G'),
      MinSize: 0,
      MaxSize: 1,
      AvailabilityZones: ['us-east-1a'],
      LaunchTemplate: { LaunchTemplateId: TOKEN.ref('LT'), Version: TOKEN.att('LT', 'LatestVersionNumber') },
    });
    expect(stepOf(steps, 'P')).toMatchObject({
      judged: true,
      input: { PolicyName: TOKEN.name('P'), AutoScalingGroupName: TOKEN.ref('G'), PolicyType: 'SimpleScaling', AdjustmentType: 'ChangeInCapacity', ScalingAdjustment: 1 },
    });
  });

  test('CloudFormation-only shapes: Cooldown, VPCZoneIdentifier, notifications and metrics collection', () => {
    const steps = toApiInput({
      Resources: {
        LT: lt,
        V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        S1: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'V' }, CidrBlock: '10.0.1.0/24', AvailabilityZone: 'us-east-1a' } },
        S2: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'V' }, CidrBlock: '10.0.2.0/24', AvailabilityZone: 'us-east-1b' } },
        T: { Type: 'AWS::SNS::Topic' },
        G: {
          Type: ASG,
          Properties: {
            MinSize: 0,
            MaxSize: 1,
            Cooldown: '120',
            VPCZoneIdentifier: [{ Ref: 'S1' }, { Ref: 'S2' }],
            LaunchTemplate: { LaunchTemplateId: { Ref: 'LT' }, Version: '1' },
            NotificationConfigurations: [{ TopicARN: { Ref: 'T' }, NotificationTypes: ['autoscaling:EC2_INSTANCE_LAUNCH'] }],
            NotificationConfiguration: { TopicARN: { 'Fn::Sub': 'arn:aws:sns:us-west-2:${AWS::AccountId}:x' }, NotificationTypes: ['autoscaling:TEST_NOTIFICATION'] },
            MetricsCollection: [{ Granularity: '1Minute', Metrics: ['GroupMinSize'] }],
            Tags: [{ Key: 'k', Value: 'v', PropagateAtLaunch: 'true' }],
          },
        },
      },
    });
    const g = stepOf(steps, 'G');
    expect(g.input).toMatchObject({ DefaultCooldown: 120, VPCZoneIdentifier: `${TOKEN.ref('S1')},${TOKEN.ref('S2')}`, Tags: [{ Key: 'k', Value: 'v', PropagateAtLaunch: true }] });
    expect(g.input).not.toHaveProperty('Cooldown');
    expect(g.input).not.toHaveProperty('NotificationConfigurations');
    expect(g.notifications).toEqual([
      { TopicARN: TOKEN.ref('T'), NotificationTypes: ['autoscaling:EC2_INSTANCE_LAUNCH'] },
      { TopicARN: `arn:aws:sns:us-west-2:${TOKEN.account}:x`, NotificationTypes: ['autoscaling:TEST_NOTIFICATION'] },
    ]);
    expect(g.metrics).toEqual([{ Granularity: '1Minute', Metrics: ['GroupMinSize'] }]);
  });

  test('generated names: policies and scheduled actions always (read-only in CloudFormation), hooks and groups when not written', () => {
    const steps = toApiInput(tpl({
      S: { Type: SCHED, Properties: { AutoScalingGroupName: { Ref: 'G' }, DesiredCapacity: '1', StartTime: '2099-01-01T00:00:00Z' } },
      H: { Type: HOOK, Properties: { AutoScalingGroupName: { Ref: 'G' }, LifecycleTransition: 'autoscaling:EC2_INSTANCE_LAUNCHING', LifecycleHookName: 'h1', HeartbeatTimeout: '60' } },
      H2: { Type: HOOK, Properties: { AutoScalingGroupName: { Ref: 'G' }, LifecycleTransition: 'autoscaling:EC2_INSTANCE_TERMINATING' } },
      W: { Type: WP, Properties: { AutoScalingGroupName: { Ref: 'G' }, MinSize: 0, MaxGroupPreparedCapacity: '1', InstanceReusePolicy: { ReuseOnScaleIn: 'true' } } },
    }, { AutoScalingGroupName: 'my-group' }));
    expect(stepOf(steps, 'G').input.AutoScalingGroupName).toBe('my-group');
    expect(stepOf(steps, 'S').input).toEqual({ ScheduledActionName: TOKEN.name('S'), AutoScalingGroupName: TOKEN.ref('G'), DesiredCapacity: 1, StartTime: '2099-01-01T00:00:00Z' });
    expect(stepOf(steps, 'H').input).toMatchObject({ LifecycleHookName: 'h1', HeartbeatTimeout: 60 });
    expect(stepOf(steps, 'H2').input.LifecycleHookName).toBe(TOKEN.name('H2'));
    expect(stepOf(steps, 'W').input).toEqual({ AutoScalingGroupName: TOKEN.ref('G'), MinSize: 0, MaxGroupPreparedCapacity: 1, InstanceReusePolicy: { ReuseOnScaleIn: true } });
  });

  test('unknown and API-only fields, read-only names, launch configurations, other resources and dynamic references are errors', () => {
    expect(() => toApiInput(tpl({}, { Foo: 1 }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({}, { DefaultCooldown: 10 }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({}, { Tags: [{ Key: 'k', Value: 'v', PropagateAtLaunch: true, ResourceType: 'auto-scaling-group' }] }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ P: { Type: POLICY, Properties: { AutoScalingGroupName: { Ref: 'G' }, PolicyName: 'p', PolicyType: 'SimpleScaling' } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ P: { Type: POLICY, Properties: { AutoScalingGroupName: { Ref: 'G' }, MinAdjustmentStep: 1 } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: { Type: SCHED, Properties: { AutoScalingGroupName: { Ref: 'G' }, Time: '2099-01-01T00:00:00Z' } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ S: { Type: SCHED, Properties: { AutoScalingGroupName: { Ref: 'G' }, StartTime: 'tomorrow' } } }))).toThrow(MapperError);
    expect(() => toApiInput(tpl({ C: { Type: 'AWS::AutoScaling::LaunchConfiguration', Properties: { ImageId: 'ami-1', InstanceType: 't3.micro' } } }))).toThrow(/UnsupportedOperation/);
    expect(() => toApiInput(tpl({ Q: { Type: 'AWS::S3::Bucket' } }))).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { LT: { Type: LT, Properties: { LaunchTemplateData: { ImageId: '{{resolve:ssm:/my/ami}}' } } }, G: group() } })).toThrow(MapperError);
    const gpu = { Type: LT, Properties: { LaunchTemplateData: { ElasticGpuSpecifications: [] } } };
    expect(() => toApiInput({ Resources: { LT: gpu, G: group() } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { LT: lt } })).toThrow(MapperError);
    expect(() => toApiInput({ Parameters: {}, Resources: { LT: lt, G: group() } })).toThrow(MapperError);
    expect(() => toApiInput(tpl({}, { MinSize: { 'Fn::If': ['c', 1, 0] } }))).toThrow(MapperError);
    expect(Object.keys(API_ONLY)).toContain('CreateAutoScalingGroupType');
  });

  test('round-trip view drops what Describe does not echo and normalizes timestamps', () => {
    expect(view(ASG, { AutoScalingGroupName: 'g', Tags: [], LifecycleHookSpecificationList: [], VPCZoneIdentifier: 'a,b', LaunchTemplate: { LaunchTemplateName: 'n', Version: '1' } }))
      .toEqual({ AutoScalingGroupName: 'g', LaunchTemplate: { Version: '1' } });
    expect(view(SCHED, { StartTime: '2099-06-01T09:00:00+09:00' })).toEqual({ StartTime: '2099-06-01T00:00:00Z' });
    expect(view(WP, { AutoScalingGroupName: 'g', MinSize: 0 })).toEqual({ MinSize: 0 });
  });

  test('selects only Auto Scaling rules and reads the primary type from meta.yaml', () => {
    expect(autoscaling.selectRules(['pf-asg-tags-max-50', 'pf-elbv2-tg-port', 'pf-asg-lh-transition-enum'])).toEqual(['pf-asg-lh-transition-enum', 'pf-asg-tags-max-50']);
    expect(primaryType('pf-asg-lh-transition-enum')).toBe(HOOK);
    expect(primaryType('pf-asg-wp-poolstate-enum')).toBe(WP);
    expect(primaryType('pf-asg-sched-timezone-iana-only')).toBe(SCHED);
    expect(primaryType('pf-asg-step-interval-gap')).toBe(POLICY);
    expect(primaryType('pf-asg-tags-max-50')).toBe(ASG);
  });

  test('every target fixture maps, and the mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'autoscaling');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-asg-'));
    expect(ids.length).toBeGreaterThanOrEqual(100);
    const seen: Step[][] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => toApiInput(read(k))).not.toThrow();
      for (const [, t] of autoscaling.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(toApiInput(t)); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    const judged = (type: string) => seen.flatMap((steps) => steps.filter((s) => s.type === type));
    const has = (type: string, pred: (s: Step) => boolean) => judged(type).some(pred);
    expect(has(ASG, (s) => s.input.Tags?.length === 51)).toBe(true);
    expect(has(ASG, (s) => s.input.LifecycleHookSpecificationList?.length === 6)).toBe(true);
    expect(has(ASG, (s) => s.input.MaxInstanceLifetime === 86399)).toBe(true);
    expect(has(ASG, (s) => s.input.MixedInstancesPolicy?.LaunchTemplate?.Overrides?.length === 41)).toBe(true);
    expect(has(ASG, (s) => (s.notifications ?? []).length === 11)).toBe(true);
    expect(has(ASG, (s) => (s.metrics ?? []).some((m) => m.Granularity === undefined))).toBe(true);
    expect(has(POLICY, (s) => s.input.StepAdjustments?.length === 21)).toBe(true);
    expect(has(POLICY, (s) => s.input.PolicyType === 'Foo')).toBe(true);
    expect(has(POLICY, (s) => s.input.PredictiveScalingConfiguration?.MaxCapacityBuffer === 101)).toBe(true);
    expect(has(SCHED, (s) => s.input.Recurrence === 'cron(0 9 * * ? *)')).toBe(true);
    expect(has(SCHED, (s) => s.input.TimeZone === 'JST')).toBe(true);
    expect(has(HOOK, (s) => s.input.HeartbeatTimeout === 7201)).toBe(true);
    expect(has(WP, (s) => s.input.PoolState === 'stopped')).toBe(true);
  });
});
