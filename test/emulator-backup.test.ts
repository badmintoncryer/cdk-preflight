// emulator-sweep の AWS Backup マッパー（scripts/emulator/backup.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  arnToken, backup, genToken, idToken, mapResource, mapRole, replaceTokens, roundTripView, standIn, toApiInput, verToken,
} from '../scripts/emulator/backup';
import { MapperError } from '../scripts/emulator/family';

const NS = 'AWS::Backup::';

describe('emulator-sweep AWS Backup mapper', () => {
  test('a backup plan renames BackupPlanRule and TargetBackupVault, numbers and booleans are typed', () => {
    expect(mapResource(`${NS}BackupPlan`, {
      BackupPlan: {
        BackupPlanName: 'p',
        BackupPlanRule: [{
          RuleName: 'r',
          TargetBackupVault: 'v',
          StartWindowMinutes: '60',
          EnableContinuousBackup: 'true',
          Lifecycle: { DeleteAfterDays: 35 },
          RecoveryPointTags: { k: 'v' },
          CopyActions: [{ DestinationBackupVaultArn: 'arn:x' }],
        }],
        AdvancedBackupSettings: [{ ResourceType: 'EC2', BackupOptions: { WindowsVSS: 'enabled' } }],
      },
      BackupPlanTags: { k: 'v' },
    }, 'Plan').input).toEqual({
      BackupPlan: {
        BackupPlanName: 'p',
        Rules: [{
          RuleName: 'r',
          TargetBackupVaultName: 'v',
          StartWindowMinutes: 60,
          EnableContinuousBackup: true,
          Lifecycle: { DeleteAfterDays: 35 },
          RecoveryPointTags: { k: 'v' },
          CopyActions: [{ DestinationBackupVaultArn: 'arn:x' }],
        }],
        AdvancedBackupSettings: [{ ResourceType: 'EC2', BackupOptions: { WindowsVSS: 'enabled' } }],
      },
      BackupPlanTags: { k: 'v' },
    });
  });

  test('a vault splits off the access policy, notifications and lock; tag lists become maps', () => {
    const v = mapResource(`${NS}BackupVault`, {
      BackupVaultName: 'v',
      AccessPolicy: { Version: '2012-10-17', Statement: [] },
      Notifications: { SNSTopicArn: 'arn:t', BackupVaultEvents: ['BACKUP_JOB_STARTED'] },
      LockConfiguration: { MinRetentionDays: 1, ChangeableForDays: '3' },
    }, 'V');
    expect(v.input).toEqual({ BackupVaultName: 'v' });
    expect(v.extras).toEqual({
      accessPolicy: '{"Version":"2012-10-17","Statement":[]}',
      notifications: { SNSTopicArn: 'arn:t', BackupVaultEvents: ['BACKUP_JOB_STARTED'] },
      lock: { MinRetentionDays: 1, ChangeableForDays: 3 },
    });
    expect(mapResource(`${NS}Framework`, {
      FrameworkName: 'f',
      FrameworkControls: [{ ControlName: 'C', ControlScope: { Tags: [{ Key: 'k', Value: 'v' }] } }],
      FrameworkTags: [{ Key: 'a', Value: 'b' }],
    }, 'F').input).toEqual({ FrameworkName: 'f', FrameworkControls: [{ ControlName: 'C', ControlScope: { Tags: { k: 'v' } } }], FrameworkTags: { a: 'b' } });
  });

  test('restore testing plans and selections are wrapped as the API wants them', () => {
    expect(mapResource(`${NS}RestoreTestingPlan`, {
      RestoreTestingPlanName: 'p',
      ScheduleExpression: 'cron(0 0 1 1 ? 2035)',
      StartWindowHours: 1,
      RecoveryPointSelection: { Algorithm: 'LATEST_WITHIN_WINDOW', IncludeVaults: ['*'], RecoveryPointTypes: ['SNAPSHOT'] },
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'P').input).toEqual({
      RestoreTestingPlan: {
        RestoreTestingPlanName: 'p',
        ScheduleExpression: 'cron(0 0 1 1 ? 2035)',
        StartWindowHours: 1,
        RecoveryPointSelection: { Algorithm: 'LATEST_WITHIN_WINDOW', IncludeVaults: ['*'], RecoveryPointTypes: ['SNAPSHOT'] },
      },
      Tags: { k: 'v' },
    });
    expect(mapResource(`${NS}RestoreTestingSelection`, {
      RestoreTestingPlanName: 'p', RestoreTestingSelectionName: 's', ProtectedResourceType: 'EBS', IamRoleArn: 'arn:r', ProtectedResourceArns: ['*'],
    }, 'S').input).toEqual({
      RestoreTestingPlanName: 'p',
      RestoreTestingSelection: { RestoreTestingSelectionName: 's', ProtectedResourceType: 'EBS', IamRoleArn: 'arn:r', ProtectedResourceArns: ['*'] },
    });
  });

  test('unknown fields and API spellings are errors, never dropped', () => {
    expect(() => mapResource(`${NS}BackupVault`, { BackupVaultName: 'v', Foo: 1 }, 'V')).toThrow(MapperError);
    expect(() => mapResource(`${NS}BackupVault`, { BackupVaultName: 'v', CreatorRequestId: 'x' }, 'V')).toThrow(MapperError);
    expect(() => mapResource(`${NS}BackupPlan`, { BackupPlan: { BackupPlanName: 'p', Rules: [] } }, 'P')).toThrow(MapperError);
    expect(() => mapResource(`${NS}BackupPlan`, { BackupPlan: { BackupPlanName: 'p', BackupPlanRule: [{ RuleName: 'r', TargetBackupVaultName: 'v' }] } }, 'P')).toThrow(MapperError);
    expect(() => mapResource(`${NS}BackupPlan`, { BackupPlan: { BackupPlanName: 'p', BackupPlanRule: [{ RuleName: 'r', TargetBackupVault: 'v', StartWindowMinutes: 'x' }] } }, 'P')).toThrow(MapperError);
    expect(() => mapResource(`${NS}LogicallyAirGappedBackupVault`, { BackupVaultName: 'v', MinRetentionDays: 7, MaxRetentionDays: 7, MpaApprovalTeamArn: 'a' }, 'V')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Framework`, { FrameworkName: 'f', FrameworkControls: [], FrameworkTags: [{ Key: 'k', Value: 1 }] }, 'F')).toThrow(MapperError);
    expect(() => mapRole({ AssumeRolePolicyDocument: {}, PermissionsBoundary: 'arn:p' }, 'R')).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { V: { Type: `${NS}BackupVault`, Properties: { BackupVaultName: 'v' }, Condition: 'C' } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { Q: { Type: 'AWS::SQS::Queue', Properties: {} } } })).toThrow(MapperError);
  });

  test('references become tokens, roles are created first, buckets, topics and keys are stand-ins', () => {
    const t = {
      Resources: {
        Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Statement: [] }, Policies: [{ PolicyName: 'p', PolicyDocument: { Statement: [] } }] } },
        Bucket: { Type: 'AWS::S3::Bucket' },
        Topic: { Type: 'AWS::SNS::Topic', Properties: {} },
        Vault: { Type: `${NS}BackupVault`, Properties: { BackupVaultName: 'v', Notifications: { SNSTopicArn: { Ref: 'Topic' }, BackupVaultEvents: ['BACKUP_JOB_STARTED'] } } },
        Plan: { Type: `${NS}BackupPlan`, Properties: { BackupPlan: { BackupPlanName: 'p', BackupPlanRule: [{ RuleName: 'r', TargetBackupVault: { Ref: 'Vault' } }] } } },
        Sel: { Type: `${NS}BackupSelection`, Properties: { BackupPlanId: { Ref: 'Plan' }, BackupSelection: { SelectionName: 's', IamRoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] }, Resources: ['*'] } } },
        Rp: { Type: `${NS}ReportPlan`, Properties: { ReportPlanName: 'r', ReportDeliveryChannel: { S3BucketName: { Ref: 'Bucket' } }, ReportSetting: { ReportTemplate: 'BACKUP_JOB_REPORT' } } },
      },
    };
    const { roles, calls } = toApiInput(t);
    expect(roles.map((r) => r.logicalId)).toEqual(['Role']);
    expect(roles[0].inline).toEqual([{ PolicyName: 'p', PolicyDocument: '{"Statement":[]}' }]);
    expect(calls.map((c) => c.logicalId)).toEqual(['Vault', 'Plan', 'Sel', 'Rp']);
    expect(calls[0].extras?.notifications?.SNSTopicArn).toBe(standIn('AWS::SNS::Topic', 'Topic'));
    expect(calls[1].input).toEqual({ BackupPlan: { BackupPlanName: 'p', Rules: [{ RuleName: 'r', TargetBackupVaultName: idToken('Vault') }] } });
    expect(calls[2].input).toEqual({ BackupPlanId: idToken('Plan'), BackupSelection: { SelectionName: 's', IamRoleArn: arnToken('Role'), Resources: ['*'] } });
    expect(calls[2].deps).toEqual(['Plan', 'Role']);
    expect((calls[3].input.ReportDeliveryChannel as any).S3BucketName).toBe(standIn('AWS::S3::Bucket', 'Bucket'));
    expect(() => toApiInput({ Resources: { S: { Type: `${NS}BackupSelection`, Properties: { BackupPlanId: { Ref: 'Missing' } } } } })).toThrow(MapperError);
  });

  test('creation follows DependsOn too', () => {
    const { calls } = toApiInput({
      Resources: {
        Sel: { Type: `${NS}RestoreTestingSelection`, DependsOn: ['Plan'], Properties: { RestoreTestingPlanName: 'p', RestoreTestingSelectionName: 's', ProtectedResourceType: 'EBS', IamRoleArn: 'arn:r' } },
        Plan: { Type: `${NS}RestoreTestingPlan`, Properties: { RestoreTestingPlanName: 'p', ScheduleExpression: 'x', RecoveryPointSelection: { Algorithm: 'A', IncludeVaults: ['*'], RecoveryPointTypes: ['SNAPSHOT'] } } },
      },
    });
    expect(calls.map((c) => c.logicalId)).toEqual(['Plan', 'Sel']);
  });

  test('omitted framework and report plan names are generated, as CloudFormation does', () => {
    expect(mapResource(`${NS}Framework`, { FrameworkControls: [{ ControlName: 'C' }] }, 'Fw').input.FrameworkName).toBe(genToken('Fw'));
    expect(mapResource(`${NS}ReportPlan`, { ReportDeliveryChannel: { S3BucketName: 'b' }, ReportSetting: { ReportTemplate: 'T' } }, 'Rp').input.ReportPlanName).toBe(genToken('Rp'));
    expect(replaceTokens({ a: genToken('Fw') }, { id: {}, arn: {}, ver: {}, gen: { Fw: 'g' } })).toEqual({ a: 'g' });
  });

  test('tokens are replaced with what the call created', () => {
    expect(replaceTokens({ a: idToken('P'), b: arnToken('P'), c: verToken('P') }, { id: { P: 'id' }, arn: { P: 'arn' }, ver: { P: 'v1' } })).toEqual({ a: 'id', b: 'arn', c: 'v1' });
    expect(() => replaceTokens({ a: idToken('X') }, { id: {}, arn: {}, ver: {} })).toThrow(MapperError);
  });

  test('round trip view drops what the read-back does not echo', () => {
    expect(roundTripView('vault', { BackupVaultName: 'v', BackupVaultTags: { k: 'v' } })).toEqual({ BackupVaultName: 'v' });
    expect(roundTripView('selection', { BackupPlanId: 'p', BackupSelection: { SelectionName: 's' } })).toEqual({ BackupSelection: { SelectionName: 's' } });
    expect(roundTripView('rtselection', { RestoreTestingPlanName: 'p', RestoreTestingSelection: { RestoreTestingSelectionName: 's', RestoreMetadataOverrides: { a: 'b' } } }))
      .toEqual({ RestoreTestingSelection: { RestoreTestingSelectionName: 's' } });
  });

  test('selects every Backup rule', () => {
    expect(backup.selectRules(['pf-backup-start-window-minutes-min', 'pf-route53-x'])).toEqual(['pf-backup-start-window-minutes-min']);
  });

  test('every pass and fail template of the Backup rules maps, and mutants start with the base pass', () => {
    const root = path.join(__dirname, '..', 'rules', 'backup');
    for (const id of fs.readdirSync(root).filter((x) => x.startsWith('pf-backup-'))) {
      if (backup.notApplicable?.[id]) continue;
      const dir = path.join(root, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(dir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(dir, 'fail.template.json'), 'utf8'));
      expect(() => toApiInput(pass)).not.toThrow();
      expect(() => toApiInput(fail)).not.toThrow();
      const ms = [...backup.mutants(id, pass, fail)];
      expect(ms[0][0]).toBe('base-pass');
      expect(ms.length).toBeGreaterThan(2);
    }
  });
});
