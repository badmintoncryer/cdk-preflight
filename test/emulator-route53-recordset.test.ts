// emulator-sweep の Route 53 レコードセット マッパー（scripts/emulator/route53-recordset.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  COLL_HELPER, HC_HELPER, mapRecord, maskIds, normalizeRrset, plan, privateZone, RDATA, recordPaths, route53RecordSet, substitute,
  withRecord, ZONE_TOKEN,
} from '../scripts/emulator/route53-recordset';

const ZONE = { Type: 'AWS::Route53::HostedZone', Properties: { Name: 'cdkpf-example.com.' } };
const rs = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
  Resources: { Zone: ZONE, Rec: { Type: 'AWS::Route53::RecordSet', Properties: { HostedZoneId: { Ref: 'Zone' }, ...props } }, ...extra },
});
const a = { Name: 'www.cdkpf-example.com', Type: 'A', TTL: '60', ResourceRecords: ['192.0.2.1'] };

describe('emulator-sweep Route 53 record set mapper', () => {
  test('CloudFormation strings are typed as the API wants; ResourceRecords become { Value }', () => {
    expect(mapRecord({ ...a, SetIdentifier: 's1', Weight: '10', MultiValueAnswer: 'false' }, {}, 'R')).toEqual({
      Name: 'www.cdkpf-example.com', Type: 'A', TTL: 60, ResourceRecords: [{ Value: '192.0.2.1' }], SetIdentifier: 's1', Weight: 10, MultiValueAnswer: false,
    });
    expect(mapRecord({ ...a, GeoProximityLocation: { AWSRegion: 'us-east-1', Bias: '-5', Coordinates: { Latitude: '1', Longitude: '2' } } }, {}, 'R').GeoProximityLocation)
      .toEqual({ AWSRegion: 'us-east-1', Bias: -5, Coordinates: { Latitude: '1', Longitude: '2' } });
  });

  test('EvaluateTargetHealth defaults to false; a same-zone alias target becomes the zone token', () => {
    expect(mapRecord({ Name: 'x', Type: 'A', AliasTarget: { DNSName: 'd.cloudfront.net', HostedZoneId: 'Z2FDTNDATAQYW2' } }, {}, 'R').AliasTarget)
      .toEqual({ DNSName: 'd.cloudfront.net', HostedZoneId: 'Z2FDTNDATAQYW2', EvaluateTargetHealth: false });
    expect(mapRecord({ Name: 'x', Type: 'A', AliasTarget: { DNSName: 'b', HostedZoneId: { Ref: 'Zone' } } }, { Zone: ZONE }, 'R').AliasTarget.HostedZoneId).toBe(ZONE_TOKEN);
  });

  test('prerequisites are planned and references become tokens that substitute() resolves', () => {
    const t = rs({ ...a, SetIdentifier: 's', Weight: 1, HealthCheckId: { Ref: 'HC' }, CidrRoutingConfig: { CollectionId: { 'Fn::GetAtt': ['C', 'Id'] }, LocationName: 'l' } }, {
      HC: { Type: 'AWS::Route53::HealthCheck', Properties: { HealthCheckConfig: { Type: 'HTTP', FullyQualifiedDomainName: 'example.com', Port: '80' } } },
      C: { Type: 'AWS::Route53::CidrCollection', Properties: { Name: { 'Fn::Sub': '${AWS::StackName}-c' }, Locations: [{ LocationName: 'l', CidrList: ['192.0.2.0/24'] }] } },
    });
    const p = plan(t);
    expect(p.healthChecks.HC).toEqual({ Type: 'HTTP', FullyQualifiedDomainName: 'example.com', Port: 80 });
    expect(p.collections.C.Name).toBe('cdkpf-emu-c');
    const sent = substitute(p.batches[0].changes[0], { HC: 'hc-1', C: 'coll-1' });
    expect([sent.HealthCheckId, sent.CidrRoutingConfig.CollectionId]).toEqual(['hc-1', 'coll-1']);
  });

  test('a private zone carries its VPC; a group is one batch; DependsOn orders batches', () => {
    const t = privateZone({
      Resources: {
        Zone: ZONE,
        G: { Type: 'AWS::Route53::RecordSetGroup', DependsOn: 'R', Properties: { HostedZoneId: { Ref: 'Zone' }, Comment: 'c', RecordSets: [a, { ...a, Name: 'b.cdkpf-example.com' }] } },
        R: { Type: 'AWS::Route53::RecordSet', Properties: { HostedZoneName: 'cdkpf-example.com', ...a, Name: 'c.cdkpf-example.com' } },
      },
    });
    const p = plan(t);
    expect(p.zone.vpcs).toEqual([{ VPCRegion: 'us-east-1', VPCId: '<<ref:CdkpfVpc>>' }]);
    expect(p.batches.map((b) => [b.id, b.changes.length, b.comment])).toEqual([['R', 1, undefined], ['G', 2, 'c']]);
  });

  test('a literal HostedZoneId with no zone in the template stands for an existing zone', () => {
    const p = plan({ Resources: { R: { Type: 'AWS::Route53::RecordSet', Properties: { HostedZoneId: 'Z123', ...a } } } });
    expect(p.zone.name).toBe('cdkpf-example.com.');
  });

  test('unknown fields, intrinsics, foreign zones and unknown resources are errors, never dropped', () => {
    const bad = [
      rs({ ...a, Bogus: 1 }),
      rs({ ...a, TTL: { Ref: 'P' } }),
      rs({ ...a, ResourceRecords: { 'Fn::GetAtt': ['Zone', 'NameServers'] } }),
      rs({ ...a, HealthCheckId: { Ref: 'Nope' } }),
      { Resources: { Zone: ZONE, Rec: { Type: 'AWS::Route53::RecordSet', Properties: { HostedZoneName: 'other.example.', ...a } } } },
      rs(a, { Fn: { Type: 'AWS::Lambda::Function', Properties: {} } }),
      { Resources: { Zone: { ...ZONE, Properties: { ...ZONE.Properties, HostedZoneTags: [] } }, Rec: rs(a).Resources.Rec } },
      { Resources: { Zone: ZONE } },
    ];
    for (const t of bad) expect(() => route53RecordSet.toApiInput(t)).toThrow(MapperError);
  });

  test('round trip compares DNS names, not spellings', () => {
    expect(normalizeRrset({ Name: '*.Example.com', AliasTarget: { DNSName: 'D.cloudfront.net' } }))
      .toEqual({ Name: '*.example.com.', AliasTarget: { DNSName: 'd.cloudfront.net.' } });
    expect(normalizeRrset({ Name: '\\052.example.com.' }).Name).toBe('*.example.com.');
  });

  test('per-call ids are masked in error messages so qualification diffs stay stable', () => {
    expect(maskIds('alias in zone Z123 to hc abc', { [ZONE_TOKEN]: 'Z123', HC: 'abc' })).toBe('alias in zone <zone> to hc <HC>');
  });

  test('withRecord keeps the zone reference and adds the helpers a record needs', () => {
    const t = withRecord(rs(a), { resource: 'Rec' }, { ...a, HealthCheckId: { Ref: HC_HELPER }, CidrRoutingConfig: { CollectionId: { 'Fn::GetAtt': [COLL_HELPER, 'Id'] }, LocationName: 'loc1' } });
    expect(t.Resources.Rec.Properties.HostedZoneId).toEqual({ Ref: 'Zone' });
    expect(Object.keys(t.Resources).sort()).toEqual([COLL_HELPER, HC_HELPER, 'Rec', 'Zone'].sort());
    expect(() => route53RecordSet.toApiInput(t)).not.toThrow();
    expect(recordPaths({ Resources: { G: { Type: 'AWS::Route53::RecordSetGroup', Properties: { RecordSets: [a, a] } } } })).toEqual([{ resource: 'G', index: 0 }, { resource: 'G', index: 1 }]);
  });

  test('selects record set rules only', () => {
    const ids = ['pf-route53-ttl-range', 'pf-route53-healthcheck-type-enum', 'pf-route53-hostedzone-name-tld', 'pf-route53-cname-name-collision', 'pf-s3-website-x'];
    expect(route53RecordSet.selectRules(ids)).toEqual(['pf-route53-cname-name-collision', 'pf-route53-ttl-range']);
  });

  test('templates of every target rule map (or are declared), and mutants cover the constraint space', () => {
    const dir = path.join(__dirname, '..', 'rules', 'route53');
    const ids = route53RecordSet.selectRules(fs.readdirSync(dir));
    expect(ids.length).toBeGreaterThanOrEqual(80);
    const declared = new Set([...Object.keys(route53RecordSet.notApplicable ?? {}), ...Object.keys(route53RecordSet.translationLoss)]);
    const seen: any[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      if (!declared.has(id)) for (const k of ['pass', 'fail']) expect([id, k, (() => { try { route53RecordSet.toApiInput(read(k)); return 'ok'; } catch (e) { return (e as Error).message; } })()]).toEqual([id, k, 'ok']);
      for (const [, t] of route53RecordSet.mutants(id, read('pass'), read('fail'))) {
        try {
          seen.push(route53RecordSet.toApiInput(t));
        } catch (e) {
          if (!(e instanceof MapperError)) throw e;
        }
      }
    }
    const recs = seen.flatMap((s) => s.ChangeBatches.flatMap((b: any) => b.Changes.map((c: any) => c.ResourceRecordSet)));
    const has = (pred: (r: any) => boolean) => recs.some(pred);
    for (const t of Object.keys(RDATA)) expect([t, has((r) => r.Type === t)]).toEqual([t, true]);
    for (const k of ['TTL', 'Weight', 'SetIdentifier', 'Region', 'Failover', 'MultiValueAnswer', 'GeoLocation', 'GeoProximityLocation', 'HealthCheckId', 'CidrRoutingConfig', 'AliasTarget']) {
      expect([k, has((r) => k in r)]).toEqual([k, true]);
    }
    expect(has((r) => r.TTL === 2147483648)).toBe(true);
    expect(has((r) => r.ResourceRecords?.length === 401)).toBe(true);
    expect(seen.some((s) => s.HostedZone.VPCs)).toBe(true);
    expect(seen.some((s) => s.ChangeBatches.some((b: any) => b.Changes.length === 101))).toBe(true);
  });
});
