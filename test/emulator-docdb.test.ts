// emulator-sweep の DocumentDB マッパー（scripts/emulator/docdb.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  arnToken, docdb, mapResource, nameMap, nameToken, refToken, replaceTokens, roundTrip, targetOf, toApiInput,
} from '../scripts/emulator/docdb';
import { MapperError } from '../scripts/emulator/family';

const CLUSTER = 'AWS::DocDB::DBCluster';
const INSTANCE = 'AWS::DocDB::DBInstance';

describe('emulator-sweep DocumentDB mapper', () => {
  test('CloudFormation names are the API names, values are typed, Engine is docdb and an omitted identifier is generated', () => {
    expect(mapResource(CLUSTER, {
      MasterUsername: 'u',
      MasterUserPassword: 'p',
      Port: '27018',
      StorageEncrypted: 'true',
      ServerlessV2ScalingConfiguration: { MinCapacity: '0.5', MaxCapacity: 8 },
      Tags: [{ Key: 'k', Value: 'v' }],
      RotateMasterUserPassword: true,
    }, 'C')).toEqual({
      logicalId: 'C',
      kind: 'cluster',
      op: 'create',
      input: {
        MasterUsername: 'u',
        MasterUserPassword: 'p',
        Port: 27018,
        StorageEncrypted: true,
        ServerlessV2ScalingConfiguration: { MinCapacity: 0.5, MaxCapacity: 8 },
        Tags: [{ Key: 'k', Value: 'v' }],
        Engine: 'docdb',
        DBClusterIdentifier: nameToken('C'),
      },
    });
    expect(mapResource(INSTANCE, { DBClusterIdentifier: 'c', DBInstanceClass: 'db.t3.medium', CertificateRotationRestart: true }, 'I').input)
      .toEqual({ DBClusterIdentifier: 'c', DBInstanceClass: 'db.t3.medium', Engine: 'docdb', DBInstanceIdentifier: nameToken('I') });
  });

  test('the parameter group renames Name / Family and sends Parameters with ModifyDBClusterParameterGroup', () => {
    const pg = mapResource('AWS::DocDB::DBClusterParameterGroup', { Name: 'pg', Family: 'docdb5.0', Description: 'd', Parameters: { tls: 'disabled', ttl_monitor: 'enabled' } }, 'PG');
    expect(pg.input).toEqual({ DBClusterParameterGroupName: 'pg', DBParameterGroupFamily: 'docdb5.0', Description: 'd' });
    expect(pg.after).toEqual([{
      Parameters: [
        { ParameterName: 'tls', ParameterValue: 'disabled', ApplyMethod: 'pending-reboot' },
        { ParameterName: 'ttl_monitor', ParameterValue: 'enabled', ApplyMethod: 'pending-reboot' },
      ],
    }]);
  });

  test('a cluster with SourceDBClusterIdentifier is a point-in-time restore, after its source', () => {
    const a = toApiInput({
      Resources: {
        R: { Type: CLUSTER, Properties: { SourceDBClusterIdentifier: { Ref: 'Src' }, RestoreType: 'copy-on-write', RestoreToTime: '2026-09-22T00:00:00Z' } },
        Src: { Type: CLUSTER, Properties: { MasterUsername: 'u', MasterUserPassword: 'p' } },
      },
    });
    expect(a.calls.map((c) => [c.logicalId, c.op])).toEqual([['Src', 'create'], ['R', 'restore']]);
    expect(a.calls[1].input).toEqual({
      SourceDBClusterIdentifier: refToken('Src'), RestoreType: 'copy-on-write', RestoreToTime: new Date('2026-09-22T00:00:00Z'), DBClusterIdentifier: nameToken('R'),
    });
  });

  test('unknown fields, API-only fields, snapshot restore and restore-only fields on a create are mapper errors', () => {
    expect(() => mapResource(CLUSTER, { Bogus: 1 }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource(CLUSTER, { Engine: 'docdb' }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource(INSTANCE, { DBClusterIdentifier: 'c', DBInstanceClass: 'x', PromotionTier: 1 }, 'I')).toThrow(/unhandled fields/);
    expect(() => mapResource(CLUSTER, { SnapshotIdentifier: 's' }, 'C')).toThrow(/RestoreDBClusterFromSnapshot/);
    expect(() => mapResource(CLUSTER, { UseLatestRestorableTime: true }, 'C')).toThrow(/only for a restore/);
    expect(() => mapResource(CLUSTER, { SourceDBClusterIdentifier: 'x', MasterUsername: 'u' }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource('AWS::DocDB::GlobalCluster', { GlobalClusterIdentifier: 'g', Tags: [] }, 'G')).toThrow(/no tags/);
    expect(() => toApiInput({ Resources: { L: { Type: 'AWS::Lambda::Function', Properties: {} }, C: { Type: CLUSTER, Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { C: { Type: CLUSTER, Condition: 'X', Properties: {} } } })).toThrow(/Condition/);
  });

  test('references: DocumentDB resources and EC2 / SNS prerequisites become tokens', () => {
    const a = toApiInput({
      Resources: {
        V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        S0: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'V' }, CidrBlock: '10.0.0.0/24', AvailabilityZone: { 'Fn::Select': [1, { 'Fn::GetAZs': '' }] } } },
        T: { Type: 'AWS::SNS::Topic' },
        G: { Type: 'AWS::DocDB::DBSubnetGroup', Properties: { DBSubnetGroupDescription: 'd', SubnetIds: [{ Ref: 'S0' }] } },
        C: { Type: CLUSTER, Properties: { DBSubnetGroupName: { Ref: 'G' } } },
        I: { Type: INSTANCE, Properties: { DBClusterIdentifier: { Ref: 'C' }, DBInstanceClass: 'db.t3.medium' } },
        E: { Type: 'AWS::DocDB::EventSubscription', Properties: { SnsTopicArn: { Ref: 'T' }, SourceType: 'db-instance', SourceIds: [{ Ref: 'I' }] } },
      },
    });
    expect(a.prereqs.map((p) => p.logicalId)).toEqual(['V', 'S0', 'T']);
    expect(a.prereqs[1].input).toEqual({ VpcId: refToken('V'), CidrBlock: '10.0.0.0/24', AvailabilityZone: 'us-east-1b' });
    expect(a.calls.map((c) => c.kind)).toEqual(['sng', 'cluster', 'instance', 'es']);
    expect(a.calls[3].input).toMatchObject({ SnsTopicArn: refToken('T'), SourceIds: [refToken('I')] });
    expect(() => toApiInput({ Resources: { C: { Type: CLUSTER, Properties: { KmsKeyId: { 'Fn::GetAtt': ['Nope', 'Arn'] } } } } })).toThrow(/cannot be resolved/);
  });

  test('names: generated ones are replaced, written ones re-randomized, references follow', () => {
    const a = toApiInput({
      Resources: {
        C: { Type: CLUSTER, Properties: { DBClusterIdentifier: 'cdkpf-c1' } },
        I: { Type: INSTANCE, Properties: { DBClusterIdentifier: 'cdkpf-c1', DBInstanceClass: 'db.t3.medium' } },
      },
    });
    const names = nameMap(a);
    const sent = replaceTokens(a.calls, {}, {}, names);
    expect(sent[0].input.DBClusterIdentifier).not.toBe('cdkpf-c1');
    expect(sent[1].input.DBClusterIdentifier).toBe(sent[0].input.DBClusterIdentifier);
    expect(sent[1].input.DBInstanceIdentifier).toMatch(/^cdkpf-i-[0-9a-f]{8}$/);
    expect(() => replaceTokens({ x: arnToken('Nope') }, {}, {}, names)).toThrow(MapperError);
  });

  test('round trip compares only the echoed fields, case-insensitively for identifiers and windows', () => {
    expect(roundTrip('cluster', {
      DBClusterIdentifier: 'Cdkpf-A',
      MasterUserPassword: 'secret',
      PreferredMaintenanceWindow: 'Mon:07:00-Mon:07:30',
      DBClusterParameterGroupName: 'pg',
      EnableCloudwatchLogsExports: ['profiler', 'audit'],
      BackupRetentionPeriod: 7,
    }, {
      DBClusterIdentifier: 'cdkpf-a',
      PreferredMaintenanceWindow: 'mon:07:00-mon:07:30',
      DBClusterParameterGroup: 'pg',
      EnabledCloudwatchLogsExports: ['audit', 'profiler'],
      BackupRetentionPeriod: 1,
    })).toEqual(['BackupRetentionPeriod: submitted 7 != returned 1']);
  });

  test('every DocumentDB fixture maps', () => {
    const dir = path.join(__dirname, '..', 'rules', 'docdb');
    const errors: string[] = [];
    for (const r of fs.readdirSync(dir)) {
      for (const f of fs.readdirSync(path.join(dir, r, 'templates'))) {
        try {
          toApiInput(JSON.parse(fs.readFileSync(path.join(dir, r, 'templates', f), 'utf8')));
        } catch (e) {
          errors.push(`${r}/${f}: ${(e as Error).message}`);
        }
      }
    }
    expect(errors).toEqual([]);
  });

  test('mutants target the resource the fail template changes and keep the rest of the template', () => {
    const pass = { Resources: { C: { Type: CLUSTER, Properties: { MasterUsername: 'u' } }, I: { Type: INSTANCE, Properties: { DBClusterIdentifier: { Ref: 'C' }, DBInstanceClass: 'db.t3.medium', AvailabilityZone: 'us-east-1a' } } } };
    const fail = { Resources: { C: pass.Resources.C, I: { Type: INSTANCE, Properties: { ...pass.Resources.I.Properties, AvailabilityZone: 'us-west-2a' } } } };
    expect(targetOf(pass, fail)).toBe('I');
    expect(targetOf(pass)).toBe('C');
    const ms = [...docdb.mutants('pf-docdb-x', pass, fail)];
    expect(ms[0]).toEqual(['base-pass', pass]);
    expect(ms.some(([k, t]) => k === 'fail-diff' && t.Resources.I.Properties.AvailabilityZone === 'us-west-2a')).toBe(true);
    for (const [, t] of ms) expect(t.Resources.C).toEqual(pass.Resources.C);
  });
});
