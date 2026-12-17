// emulator-sweep の Transfer Family マッパー（scripts/emulator/transfer.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import { substitute, toApiInput, transfer } from '../scripts/emulator/transfer';

const t = (resources: Record<string, unknown>) => ({ Resources: resources });

describe('emulator-sweep Transfer Family mapper', () => {
  test('a server keeps its field names; numbers from strings, stand-ins for VPC and subnet, the template account read as the emulator account', () => {
    const { calls, logGroups } = toApiInput(t({
      Vpc: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
      Sub: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'Vpc' }, CidrBlock: '10.0.1.0/24' } },
      Logs: { Type: 'AWS::Logs::LogGroup', Properties: { LogGroupName: 'lg' } },
      X: {
        Type: 'AWS::Transfer::Server',
        Properties: {
          Protocols: ['SFTP'],
          EndpointType: 'VPC',
          EndpointDetails: { VpcId: { Ref: 'Vpc' }, SubnetIds: [{ Ref: 'Sub' }] },
          ProtocolDetails: { SftpPorts: [{ SftpPort: '2222' }] },
          LoggingRole: 'arn:aws:iam::123456789012:role/r',
          StructuredLogDestinations: [{ 'Fn::GetAtt': ['Logs', 'Arn'] }],
          Tags: [{ Key: 'k', Value: 'v' }],
        },
      },
    }));
    expect(logGroups).toEqual([{ id: 'Logs', name: 'lg' }]);
    expect(calls).toHaveLength(1);
    const i = calls[0].input;
    expect(i.ProtocolDetails).toEqual({ SftpPorts: [{ SftpPort: 2222 }] });
    expect(i.EndpointDetails.VpcId).toMatch(/^vpc-[0-9a-f]{17}$/);
    expect(i.EndpointDetails.SubnetIds[0]).toMatch(/^subnet-[0-9a-f]{17}$/);
    expect(i.LoggingRole).toBe('arn:aws:iam::000000000000:role/r');
    expect(i.StructuredLogDestinations).toEqual(['arn:aws:logs:us-east-1:000000000000:log-group:lg:*']);
  });

  test('references between Transfer resources become tokens, created in dependency order', () => {
    const { calls } = toApiInput(t({
      A: { Type: 'AWS::Transfer::Agreement', Properties: { ServerId: { 'Fn::GetAtt': ['S', 'ServerId'] }, LocalProfileId: { Ref: 'L' }, PartnerProfileId: { Ref: 'P' }, AccessRole: 'arn:aws:iam::123456789012:role/r' } },
      L: { Type: 'AWS::Transfer::Profile', Properties: { As2Id: 'l', ProfileType: 'LOCAL', CertificateIds: [{ Ref: 'C' }] } },
      P: { Type: 'AWS::Transfer::Profile', Properties: { As2Id: 'p', ProfileType: 'PARTNER' } },
      C: { Type: 'AWS::Transfer::Certificate', Properties: { Usage: 'SIGNING', Certificate: 'PEM', ActiveDate: '2030-01-01T00:00:00Z' } },
      S: { Type: 'AWS::Transfer::Server', Properties: { Protocols: ['AS2'], WorkflowDetails: { OnUpload: [{ WorkflowId: { Ref: 'W' }, ExecutionRole: 'arn:aws:iam::123456789012:role/r' }] } } },
      W: { Type: 'AWS::Transfer::Workflow', Properties: { Steps: [{ Type: 'DELETE', DeleteStepDetails: { Name: 'd' } }] } },
      U: { Type: 'AWS::Transfer::User', Properties: { ServerId: { 'Fn::GetAtt': ['S', 'ServerId'] }, UserName: 'abc', Role: 'arn:aws:iam::123456789012:role/r', SshPublicKeys: ['k1', 'k2'] } },
    }));
    expect(calls.map((c) => c.kind)).toEqual(['certificate', 'profile', 'profile', 'workflow', 'server', 'user', 'agreement']);
    expect(calls[0].input.ActiveDate).toEqual(new Date('2030-01-01T00:00:00Z'));
    expect(calls[1].input.CertificateIds).toEqual(['${cdkpf:transfer:C.CertificateId}']);
    const user = calls.find((c) => c.kind === 'user')!;
    expect(user.input.SshPublicKeyBody).toBe('k1');
    expect(user.extraKeys).toEqual(['k2']);
    expect(user.input.SshPublicKeys).toBeUndefined();
    const values = new Map([['S.ServerId', 's-0123'], ['L.ProfileId', 'p-1'], ['P.ProfileId', 'p-2']]);
    expect(substitute(calls[6].input, values)).toMatchObject({ ServerId: 's-0123', LocalProfileId: 'p-1', PartnerProfileId: 'p-2' });
    expect(() => substitute(calls[1].input, values)).toThrow(MapperError);
  });

  test('read-only and CloudFormation-only fields, unknown types, web apps, conditions and dynamic references are errors', () => {
    const bad: Record<string, unknown>[] = [
      { X: { Type: 'AWS::Transfer::Server', Properties: { Protocols: ['SFTP'], Bogus: 1 } } },
      { X: { Type: 'AWS::Transfer::Server', Properties: { ServerId: 's-0123456789abcdef0' } } },
      { X: { Type: 'AWS::Transfer::Server', Properties: { CreateWithHostKey: false } } },
      { X: { Type: 'AWS::Transfer::Server', Properties: { ProtocolDetails: { SftpPorts: [{ SftpPort: 'x' }] } } } },
      { X: { Type: 'AWS::Transfer::Server', Condition: 'C', Properties: {} } },
      { X: { Type: 'AWS::Transfer::Server', Properties: { LoggingRole: '{{resolve:ssm:/x}}' } } },
      { X: { Type: 'AWS::Transfer::Server', Properties: { Certificate: '{{resolve:secretsmanager:x}}' } } },
      { X: { Type: 'AWS::Transfer::Connector', Properties: { AccessRole: 'r', EgressType: 'SERVICE_MANAGED' } } },
      { X: { Type: 'AWS::Transfer::Connector', Properties: { AccessRole: 'r', Status: 'ACTIVE' } } },
      { X: { Type: 'AWS::Transfer::Certificate', Properties: { Usage: 'TLS', Certificate: 'c', ActiveDate: 'tomorrow' } } },
      { X: { Type: 'AWS::Transfer::WebApp', Properties: { IdentityProviderDetails: {} } } },
      { X: { Type: 'AWS::Transfer::HostKey', Properties: { ServerId: 's' } } },
      { Q: { Type: 'AWS::SQS::Queue', Properties: {} }, X: { Type: 'AWS::Transfer::Server', Properties: {} } },
      { X: { Type: 'AWS::Transfer::User', Properties: { ServerId: { Ref: 'Nope' }, UserName: 'abc', Role: 'r' } } },
      {},
    ];
    for (const b of bad) expect(() => toApiInput(t(b))).toThrow(MapperError);
  });

  test('the bench ACM certificate becomes a stand-in ARN', () => {
    const { calls } = toApiInput(t({ X: { Type: 'AWS::Transfer::Server', Properties: { Protocols: ['FTPS'], Certificate: '{{resolve:ssm:/cdkpf/fixtures/acm/wildcard-appnao-com}}' } } }));
    expect(calls[0].input.Certificate).toMatch(/^arn:aws:acm:us-east-1:000000000000:certificate\//);
  });

  test('selects only Transfer rules', () => {
    expect(transfer.selectRules(['pf-transfer-a', 'pf-s3-b', 'pf-transfer-c'])).toEqual(['pf-transfer-a', 'pf-transfer-c']);
  });

  test('templates of every target rule map, and mutants cover every Transfer resource type', () => {
    const dir = path.join(__dirname, '..', 'rules', 'transfer');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-transfer-'));
    expect(ids.length).toBeGreaterThanOrEqual(2);
    const seen: any[] = [];
    let mapped = 0;
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => toApiInput(read(k))).not.toThrow();
      for (const [, m] of transfer.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(...toApiInput(m).calls); mapped++; } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
    }
    expect(mapped).toBeGreaterThan(800);
    const has = (pred: (c: any) => boolean) => seen.some(pred);
    for (const k of ['certificate', 'profile', 'workflow', 'server', 'user', 'connector', 'agreement']) expect(has((c) => c.kind === k)).toBe(true);
    expect(has((c) => c.kind === 'server' && c.input.Protocols?.includes('FTP') && c.input.IdentityProviderType === 'SERVICE_MANAGED')).toBe(true);
    expect(has((c) => c.kind === 'server' && c.input.ProtocolDetails?.SftpPorts?.length === 4)).toBe(true);
    expect(has((c) => c.kind === 'workflow' && c.input.Steps?.length === 9)).toBe(true);
    expect(has((c) => c.kind === 'connector' && c.input.As2Config?.MdnResponse === 'ASYNC')).toBe(true);
    expect(has((c) => c.kind === 'user' && c.extraKeys?.length === 1)).toBe(true);
  });
});
