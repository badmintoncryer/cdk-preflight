// emulator-sweep の Neptune マッパー（scripts/emulator/neptune.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  arnToken, CLUSTER, CPG, GLOBAL, INSTANCE, mapResource, nameMap, nameToken, neptune, refToken, roundTrip, targetOf, toApiInput,
} from '../scripts/emulator/neptune';

describe('emulator-sweep Neptune mapper', () => {
  test('the cluster gets Engine neptune, the CloudFormation names become the API names, values are typed', () => {
    expect(mapResource(CLUSTER, {
      DBPort: '8182',
      IamAuthEnabled: 'true',
      ServerlessScalingConfiguration: { MinCapacity: '1', MaxCapacity: 2.5 },
      BackupRetentionPeriod: 7,
      DBInstanceParameterGroupName: 'dropped',
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'C').input).toEqual({
      Engine: 'neptune',
      Port: 8182,
      EnableIAMDatabaseAuthentication: true,
      ServerlessV2ScalingConfiguration: { MinCapacity: 1, MaxCapacity: 2.5 },
      BackupRetentionPeriod: 7,
      Tags: [{ Key: 'k', Value: 'v' }],
      DBClusterIdentifier: nameToken('C'),
    });
    expect(mapResource(INSTANCE, { DBInstanceClass: 'db.t4g.medium', DBClusterIdentifier: 'c', AllowMajorVersionUpgrade: true }, 'I').input)
      .toEqual({ Engine: 'neptune', DBInstanceClass: 'db.t4g.medium', DBClusterIdentifier: 'c', DBInstanceIdentifier: nameToken('I') });
  });

  test('parameter groups: Name and Family are renamed, Parameters become the Modify call', () => {
    const pg = mapResource(CPG, { Name: 'n', Family: 'neptune1.3', Description: 'd', Parameters: { neptune_enable_audit_log: 0 } }, 'PG');
    expect(pg.input).toEqual({ DBClusterParameterGroupName: 'n', DBParameterGroupFamily: 'neptune1.3', Description: 'd' });
    expect(pg.after).toEqual([{ Parameters: [{ ParameterName: 'neptune_enable_audit_log', ParameterValue: '0', ApplyMethod: 'pending-reboot' }] }]);
  });

  test('unknown fields, API-only spellings and restore fields are mapper errors, never dropped', () => {
    expect(() => mapResource(CLUSTER, { Bogus: 1 }, 'C')).toThrow(MapperError);
    expect(() => mapResource(CLUSTER, { Port: 8182 }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource(CLUSTER, { Engine: 'neptune' }, 'C')).toThrow(/unhandled fields/);
    expect(() => mapResource(INSTANCE, { DBInstanceClass: 'db.r6g.large', StorageEncrypted: true }, 'I')).toThrow(/unhandled fields/);
    expect(() => mapResource(CLUSTER, { SnapshotIdentifier: 'x' }, 'C')).toThrow(/needs another API/);
    expect(() => mapResource(CLUSTER, { AssociatedRoles: [] }, 'C')).toThrow(/needs another API/);
    expect(() => mapResource(INSTANCE, { DBSnapshotIdentifier: 'x' }, 'I')).toThrow(/needs another API/);
    expect(() => toApiInput({ Resources: { L: { Type: 'AWS::Lambda::Function', Properties: {} }, C: { Type: CLUSTER, Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { C: { Type: CLUSTER, Condition: 'X', Properties: {} } } })).toThrow(/Condition/);
  });

  test('references become tokens, the order puts referenced resources first, a global cluster from a template cluster goes after it', () => {
    const input = toApiInput({
      Resources: {
        Key: { Type: 'AWS::KMS::Key', Properties: {} },
        C: { Type: CLUSTER, Properties: { KmsKeyId: { 'Fn::GetAtt': ['Key', 'Arn'] }, StorageEncrypted: true, DBClusterParameterGroupName: { Ref: 'PG' } } },
        I: { Type: INSTANCE, Properties: { DBClusterIdentifier: { Ref: 'C' }, DBInstanceClass: 'db.r6g.large' } },
        PG: { Type: CPG, Properties: { Family: 'neptune1.3', Description: 'd' } },
        G: { Type: GLOBAL, Properties: { SourceDBClusterIdentifier: { 'Fn::GetAtt': ['C', 'DBClusterArn'] } } },
      },
    });
    expect(input.prereqs.map((p) => p.logicalId)).toEqual(['Key']);
    expect(input.calls.map((c) => `${c.logicalId}:${c.kind}`)).toEqual(['PG:cpg', 'C:cluster', 'I:instance', 'G:globalAfter']);
    expect(input.calls[1].input.KmsKeyId).toBe(refToken('Key'));
    expect(input.calls[1].input.DBClusterParameterGroupName).toBe(refToken('PG'));
    expect(input.calls[3].input.SourceDBClusterIdentifier).toBe(arnToken('C'));
    const names = nameMap(input);
    expect(names.get(nameToken('C'))).toMatch(/^cdkpf-c-[0-9a-f]{8}$/);
  });

  test('round trip reads the Describe spellings', () => {
    expect(roundTrip('cluster', { EnableIAMDatabaseAuthentication: true, PreferredBackupWindow: '07:00-07:30', Port: 1 }, {
      IAMDatabaseAuthenticationEnabled: true, PreferredBackupWindow: '07:00-07:30',
    })).toEqual([]);
    expect(roundTrip('cluster', { BackupRetentionPeriod: 7 }, { BackupRetentionPeriod: 1 })).toEqual(['BackupRetentionPeriod: submitted 7 != returned 1']);
  });

  test('every committed Neptune pass and fail template maps, and the mutants stay on the target resource', () => {
    const root = path.join(__dirname, '..', 'rules', 'neptune');
    for (const id of fs.readdirSync(root)) {
      const pass = JSON.parse(fs.readFileSync(path.join(root, id, 'templates', 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(root, id, 'templates', 'fail.template.json'), 'utf8'));
      expect(() => toApiInput(pass)).not.toThrow();
      expect(() => toApiInput(fail)).not.toThrow();
      const target = targetOf(pass, fail);
      const ms = [...neptune.mutants(id, pass, fail)];
      expect(ms.length).toBeGreaterThan(2);
      for (const [, t] of ms) expect(t.Resources[target]).toBeDefined();
    }
  });
});
