// emulator-sweep の RDS マッパー（scripts/emulator/rds.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  arnToken, mapResource, nameMap, nameToken, rds, refToken, replaceTokens, rerandomize, roundTrip, standIn, targetOf, toApiInput,
} from '../scripts/emulator/rds';

const INSTANCE = 'AWS::RDS::DBInstance';
const CLUSTER = 'AWS::RDS::DBCluster';

describe('emulator-sweep RDS mapper', () => {
  test('CloudFormation names are the API names, numbers and booleans are typed, an omitted identifier is generated', () => {
    expect(mapResource(INSTANCE, {
      Engine: 'postgres',
      DBInstanceClass: 'db.t4g.micro',
      AllocatedStorage: '20',
      MasterUsername: 'u',
      MasterUserPassword: 'p',
      MultiAZ: 'true',
      Port: '1150',
      ProcessorFeatures: [{ Name: 'coreCount', Value: 2 }],
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'Db').input).toEqual({
      Engine: 'postgres',
      DBInstanceClass: 'db.t4g.micro',
      AllocatedStorage: 20,
      MasterUsername: 'u',
      MasterUserPassword: 'p',
      MultiAZ: true,
      Port: 1150,
      ProcessorFeatures: [{ Name: 'coreCount', Value: '2' }],
      Tags: [{ Key: 'k', Value: 'v' }],
      DBInstanceIdentifier: nameToken('Db'),
    });
  });

  test('the renamed fields map to their API names and the CloudFormation-only fields are dropped', () => {
    expect(mapResource(INSTANCE, {
      Engine: 'mysql', VPCSecurityGroups: ['sg-1'], MasterUserSecret: { KmsKeyId: 'k' }, DeleteAutomatedBackups: true, AllowMajorVersionUpgrade: true,
    }, 'Db').input).toEqual({ Engine: 'mysql', VpcSecurityGroupIds: ['sg-1'], MasterUserSecretKmsKeyId: 'k', DBInstanceIdentifier: nameToken('Db') });
    expect(mapResource(CLUSTER, {
      Engine: 'aurora-postgresql', PerformanceInsightsEnabled: true, PerformanceInsightsKmsKeyId: 'k', DeleteAutomatedBackups: false,
    }, 'C').input).toEqual({ Engine: 'aurora-postgresql', EnablePerformanceInsights: true, PerformanceInsightsKMSKeyId: 'k', DBClusterIdentifier: nameToken('C') });
    const pg = mapResource('AWS::RDS::DBParameterGroup', { Family: 'mysql8.4', Description: 'd', Parameters: { max_connections: 100 } }, 'PG');
    expect(pg.input).toEqual({ DBParameterGroupFamily: 'mysql8.4', Description: 'd', DBParameterGroupName: nameToken('PG') });
    expect(pg.after).toEqual([{ Parameters: [{ ParameterName: 'max_connections', ParameterValue: '100', ApplyMethod: 'pending-reboot' }] }]);
  });

  test('unknown fields, the API-only spelling and restore fields are mapper errors, never dropped', () => {
    expect(() => mapResource(INSTANCE, { Engine: 'mysql', Bogus: 1 }, 'Db')).toThrow(MapperError);
    expect(() => mapResource(INSTANCE, { Engine: 'mysql', VpcSecurityGroupIds: ['sg-1'] }, 'Db')).toThrow(/unhandled fields/);
    expect(() => mapResource(INSTANCE, { SourceDBInstanceIdentifier: 'x' }, 'Db')).toThrow(/needs another API/);
    expect(() => mapResource(CLUSTER, { SnapshotIdentifier: 'x' }, 'C')).toThrow(/needs another API/);
    expect(() => mapResource(INSTANCE, { MasterUserSecret: { SecretArn: 'x' } }, 'Db')).toThrow(/MasterUserSecret/);
    expect(() => toApiInput({ Resources: { L: { Type: 'AWS::Lambda::Function', Properties: {} }, Db: { Type: INSTANCE, Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { Db: { Type: INSTANCE, Condition: 'C', Properties: {} } } })).toThrow(/Condition/);
  });

  test('option configurations and proxy target groups become their follow-up calls', () => {
    const og = mapResource('AWS::RDS::OptionGroup', {
      EngineName: 'mysql',
      MajorEngineVersion: '8.4',
      OptionGroupDescription: 'd',
      OptionConfigurations: [{ OptionName: 'MARIADB_AUDIT_PLUGIN', OptionSettings: [{ Name: 'SERVER_AUDIT_EVENTS', Value: 'CONNECT' }] }],
    }, 'OG');
    expect(og.after).toEqual([{ OptionsToInclude: [{ OptionName: 'MARIADB_AUDIT_PLUGIN', OptionSettings: [{ Name: 'SERVER_AUDIT_EVENTS', Value: 'CONNECT' }] }], ApplyImmediately: true }]);
    expect(mapResource('AWS::RDS::OptionGroup', { EngineName: 'mysql', MajorEngineVersion: '8.4', OptionGroupDescription: 'd', OptionConfigurations: [] }, 'OG').after).toBeUndefined();
    const ptg = mapResource('AWS::RDS::DBProxyTargetGroup', {
      TargetGroupName: 'default',
      DBProxyName: 'px',
      ConnectionPoolConfigurationInfo: { MaxConnectionsPercent: '100', MaxIdleConnectionsPercent: 40 },
      DBInstanceIdentifiers: ['db1'],
    }, 'R');
    expect(ptg.input).toEqual({ TargetGroupName: 'default', DBProxyName: 'px', ConnectionPoolConfig: { MaxConnectionsPercent: 100, MaxIdleConnectionsPercent: 40 } });
    expect(ptg.after).toEqual([{ TargetGroupName: 'default', DBProxyName: 'px', DBInstanceIdentifiers: ['db1'] }]);
  });

  test('references: RDS resources and EC2 / SNS prerequisites become tokens, roles and secrets stand-ins, Fn::GetAZs is resolved', () => {
    const tpl = {
      Resources: {
        V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        SA: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'V' }, CidrBlock: '10.0.0.0/24', AvailabilityZone: { 'Fn::Select': [1, { 'Fn::GetAZs': '' }] } } },
        T: { Type: 'AWS::SNS::Topic' },
        Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: {} } },
        Sec: { Type: 'AWS::SecretsManager::Secret', Properties: { SecretString: 'x' } },
        Sng: { Type: 'AWS::RDS::DBSubnetGroup', Properties: { DBSubnetGroupDescription: 'd', SubnetIds: [{ Ref: 'SA' }] } },
        Db: { Type: INSTANCE, Properties: { Engine: 'mysql', DBSubnetGroupName: { Ref: 'Sng' }, MonitoringRoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] }, DomainAuthSecretArn: { Ref: 'Sec' } } },
        Es: { Type: 'AWS::RDS::EventSubscription', Properties: { SnsTopicArn: { Ref: 'T' }, SourceType: 'db-instance', SourceIds: [{ Ref: 'Db' }] } },
      },
    };
    const a = toApiInput(tpl);
    expect(a.prereqs.map((p) => [p.type, p.logicalId])).toEqual([['AWS::EC2::VPC', 'V'], ['AWS::EC2::Subnet', 'SA'], ['AWS::SNS::Topic', 'T']]);
    expect(a.prereqs[1].input).toEqual({ VpcId: refToken('V'), CidrBlock: '10.0.0.0/24', AvailabilityZone: 'us-east-1b' });
    expect(a.calls.map((c) => c.kind)).toEqual(['sng', 'instance', 'es']);
    expect(a.calls[0].input.SubnetIds).toEqual([refToken('SA')]);
    expect(a.calls[1].input).toMatchObject({ DBSubnetGroupName: refToken('Sng'), MonitoringRoleArn: standIn('AWS::IAM::Role', 'Role', 'Arn'), DomainAuthSecretArn: standIn('AWS::SecretsManager::Secret', 'Sec') });
    expect(a.calls[2].input).toMatchObject({ SnsTopicArn: refToken('T'), SourceIds: [refToken('Db')] });
    expect(() => toApiInput({ Resources: { Db: { Type: INSTANCE, Properties: { MonitoringRoleArn: { 'Fn::GetAtt': ['Nope', 'Arn'] } } } } })).toThrow(/cannot be resolved/);
  });

  test('a shard group naming a cluster outside the template creates that cluster first as account state', () => {
    const a = toApiInput({ Resources: { R: { Type: 'AWS::RDS::DBShardGroup', Properties: { DBClusterIdentifier: 'cdkpf-limitless', MaxACU: 20, MinACU: 20 } } } });
    expect(a.accountState).toEqual([{ cluster: 'cdkpf-limitless' }]);
  });

  test('written names keep length, character kinds and the reserved word; generated names are replaced', () => {
    for (let i = 0; i < 20; i++) {
      const r = rerandomize('Ab-9_テスト.x');
      expect(r).toMatch(/^[A-Z][a-z]-[0-9]_テスト\.[a-z]$/);
    }
    expect(rerandomize('default')).toBe('default');
    expect(rerandomize('default.mysql8.0')).toMatch(/^default\.[a-z]{5}[0-9]\.[0-9]$/);
    const a = toApiInput({
      Resources: {
        PX: { Type: 'AWS::RDS::DBProxy', Properties: { DBProxyName: 'cdkpf-px', EngineFamily: 'MYSQL', RoleArn: 'r', Auth: [], VpcSubnetIds: ['s'] } },
        R: { Type: 'AWS::RDS::DBProxyTargetGroup', Properties: { TargetGroupName: 'default', DBProxyName: 'cdkpf-px' } },
        Db: { Type: INSTANCE, Properties: { Engine: 'mysql' } },
      },
    });
    const names = nameMap(a);
    const sent = replaceTokens(a.calls, {}, {}, names);
    const proxyName = sent.find((c) => c.kind === 'proxy')!.input.DBProxyName;
    expect(proxyName).not.toBe('cdkpf-px');
    expect(sent.find((c) => c.kind === 'ptg')!.input).toEqual({ TargetGroupName: 'default', DBProxyName: proxyName });
    expect(sent.find((c) => c.kind === 'instance')!.input.DBInstanceIdentifier).toMatch(/^cdkpf-db-[0-9a-f]{8}$/);
    expect(() => replaceTokens({ x: arnToken('Nope') }, {}, {}, names)).toThrow(MapperError);
  });

  test('round trip compares only the echoed fields, case-insensitively for identifiers and windows', () => {
    expect(roundTrip('instance', {
      DBInstanceIdentifier: 'Cdkpf-A',
      MasterUserPassword: 'secret',
      PreferredMaintenanceWindow: 'Sun:05:00-Sun:06:00',
      EnableIAMDatabaseAuthentication: true,
      DBParameterGroupName: 'pg',
      Tags: [{ Key: 'k', Value: 'v' }],
      AllocatedStorage: 20,
    }, {
      DBInstanceIdentifier: 'cdkpf-a',
      PreferredMaintenanceWindow: 'sun:05:00-sun:06:00',
      IAMDatabaseAuthenticationEnabled: true,
      DBParameterGroups: [{ DBParameterGroupName: 'pg' }],
      TagList: [{ Key: 'k', Value: 'v' }],
      AllocatedStorage: 21,
    })).toEqual(['AllocatedStorage: submitted 20 != returned 21']);
    expect(roundTrip('cluster', { AvailabilityZones: ['us-east-1b', 'us-east-1a'], Port: 1150 }, { AvailabilityZones: ['us-east-1a', 'us-east-1b'], Port: 34981 })).toEqual([]);
  });

  test('every RDS fixture maps, except the two whose cluster sits under a never-true Condition (notApplicable)', () => {
    const dir = path.join(__dirname, '..', 'rules', 'rds');
    const errors: string[] = [];
    for (const r of fs.readdirSync(dir)) {
      if (rds.notApplicable?.[r]) continue;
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
    const pass = { Resources: { PG: { Type: 'AWS::RDS::DBParameterGroup', Properties: { Family: 'mysql8.4', Description: 'd' } }, R: { Type: INSTANCE, Properties: { Engine: 'mysql', DBParameterGroupName: { Ref: 'PG' } } } } };
    const fail = { Resources: { PG: { Type: 'AWS::RDS::DBParameterGroup', Properties: { Family: 'postgres16', Description: 'd' } }, R: pass.Resources.R } };
    expect(targetOf(pass, fail)).toBe('PG');
    expect(targetOf(pass)).toBe('PG');
    const ms = [...rds.mutants('pf-rds-x', pass, fail)];
    expect(ms[0]).toEqual(['base-pass', pass]);
    expect(ms.some(([k, t]) => k === 'fail-diff' && t.Resources.PG.Properties.Family === 'postgres16')).toBe(true);
    for (const [, t] of ms) expect(t.Resources.R).toEqual(pass.Resources.R);
  });
});
