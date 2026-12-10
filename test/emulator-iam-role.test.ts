// emulator-sweep の IAM マッパー（scripts/emulator/iam-role.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  ACCOUNT_TOKEN, arnToken, decodeDoc, docOfSize, docsOf, generatedName, iamRole, idToken, nameToken, plan, renameLiteral, substitute, withoutProbes,
} from '../scripts/emulator/iam-role';

const trust = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] };
const doc = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: '*' }] };
const tpl = (resources: Record<string, unknown>) => ({ Resources: resources });

describe('emulator-sweep IAM mapper', () => {
  test('a role becomes CreateRole, PutRolePolicy per inline policy and AttachRolePolicy per managed ARN', () => {
    const p = plan(tpl({
      R: {
        Type: 'AWS::IAM::Role',
        Properties: {
          RoleName: 'my-role',
          AssumeRolePolicyDocument: trust,
          Path: '/a/',
          MaxSessionDuration: '7200',
          Description: 'd',
          PermissionsBoundary: 'arn:aws:iam::aws:policy/ReadOnlyAccess',
          Tags: [{ Key: 'k', Value: 'v' }],
          Policies: [{ PolicyName: 'p', PolicyDocument: doc }],
          ManagedPolicyArns: ['arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess'],
        },
      },
    }));
    expect(p.named).toEqual({ R: { type: 'AWS::IAM::Role', max: 64, written: 'my-role' } });
    expect(p.ops).toEqual([
      {
        op: 'CreateRole',
        id: 'R',
        input: {
          RoleName: nameToken('R'),
          AssumeRolePolicyDocument: JSON.stringify(trust),
          Path: '/a/',
          Description: 'd',
          MaxSessionDuration: 7200,
          PermissionsBoundary: 'arn:aws:iam::aws:policy/ReadOnlyAccess',
          Tags: [{ Key: 'k', Value: 'v' }],
        },
      },
      { op: 'PutRolePolicy', id: 'R', input: { RoleName: nameToken('R'), PolicyName: 'p', PolicyDocument: JSON.stringify(doc) } },
      { op: 'AttachRolePolicy', id: 'R', input: { RoleName: nameToken('R'), PolicyArn: 'arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess' } },
    ]);
  });

  test('a JSON string document is sent as written; omitted names get a generated name', () => {
    const p = plan(tpl({ R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: '{ "Version": "2012-10-17" }' } } }));
    expect(p.ops[0].input.AssumeRolePolicyDocument).toBe('{ "Version": "2012-10-17" }');
    expect(p.named.R.written).toBeUndefined();
    const g = generatedName('R', 64);
    expect(g).toMatch(/^cdkpf-R-[0-9A-F]{12}$/);
    expect(generatedName('X'.repeat(100), 64).length).toBe(64);
  });

  test('references are created first and become tokens; literal names of template resources are references', () => {
    const p = plan(tpl({
      Z: { Type: 'AWS::IAM::Policy', Properties: { PolicyName: 'p', PolicyDocument: doc, Roles: ['my-role'], Users: [{ Ref: 'U' }] } },
      M: { Type: 'AWS::IAM::ManagedPolicy', Properties: { PolicyDocument: { ...doc, Statement: [{ ...doc.Statement[0], Resource: { 'Fn::GetAtt': ['R', 'Arn'] } }] }, Roles: [{ Ref: 'R' }] } },
      R: { Type: 'AWS::IAM::Role', Properties: { RoleName: 'my-role', AssumeRolePolicyDocument: trust } },
      U: { Type: 'AWS::IAM::User', Properties: { ManagedPolicyArns: [{ Ref: 'M' }], PermissionsBoundary: { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/b' } } },
      IP: { Type: 'AWS::IAM::InstanceProfile', Properties: { Roles: [{ Ref: 'R' }] } },
    }));
    const order = p.ops.map((o) => `${o.op} ${o.id}`);
    expect(order.indexOf('CreateRole R')).toBeLessThan(order.indexOf('CreatePolicy M'));
    expect(order.indexOf('CreatePolicy M')).toBeLessThan(order.indexOf('CreateUser U'));
    expect(order.indexOf('CreateUser U')).toBeLessThan(order.indexOf('PutUserPolicy Z'));
    expect(p.ops.find((o) => o.op === 'PutRolePolicy')!.input.RoleName).toBe(nameToken('R'));
    expect(p.ops.find((o) => o.op === 'AttachUserPolicy')!.input.PolicyArn).toBe(arnToken('M'));
    expect(p.ops.find((o) => o.op === 'AttachRolePolicy')!.input).toEqual({ RoleName: nameToken('R'), PolicyArn: arnToken('M') });
    expect(p.ops.find((o) => o.op === 'CreateUser')!.input.PermissionsBoundary).toBe(`arn:aws:iam::${ACCOUNT_TOKEN}:policy/b`);
    expect(p.ops.find((o) => o.op === 'AddRoleToInstanceProfile')!.input).toEqual({ InstanceProfileName: nameToken('IP'), RoleName: nameToken('R') });
  });

  test('a name built from the stack id (Fn::Join / Fn::Select / Fn::Split) resolves to a fixed-shape literal', () => {
    const p = plan(tpl({
      M: {
        Type: 'AWS::IAM::ManagedPolicy',
        Properties: {
          ManagedPolicyName: { 'Fn::Join': ['', ['p-', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }]] }, PolicyDocument: doc,
        },
      },
    }));
    expect(p.named.M.written).toBe('p-00000000-0000-0000-0000-000000000000');
    expect(() => plan(tpl({ M: { Type: 'AWS::IAM::ManagedPolicy', Properties: { ManagedPolicyName: { 'Fn::Select': [5, ['a']] }, PolicyDocument: doc } } }))).toThrow(MapperError);
  });

  test('tokens are replaced by what the emulator made', () => {
    const made = { R: { name: 'n', arn: 'arn:aws:iam::000000000000:role/n', id: 'AROA1' } };
    expect(substitute(`${nameToken('R')} ${arnToken('R')} ${idToken('R')} ${ACCOUNT_TOKEN} ${nameToken('X')}`, '000000000000', made))
      .toBe(`n arn:aws:iam::000000000000:role/n AROA1 000000000000 ${nameToken('X')}`);
  });

  test('renaming keeps length and every character that is not a letter or digit', () => {
    const r = renameLiteral('my-role+=,.@_テスト');
    expect(r.length).toBe('my-role+=,.@_テスト'.length);
    expect(r.replace(/[A-Za-z0-9]/g, 'x')).toBe('xx-xxxx+=,.@_テスト');
  });

  test('OIDC provider, service-linked role, user, group and the three inline policy types', () => {
    const p = plan(tpl({
      O: { Type: 'AWS::IAM::OIDCProvider', Properties: { Url: 'https://e.com', ClientIdList: ['a'], ThumbprintList: ['f'.repeat(40)] } },
      S: { Type: 'AWS::IAM::ServiceLinkedRole', Properties: { AWSServiceName: 'elasticloadbalancing.amazonaws.com' } },
      G: { Type: 'AWS::IAM::Group', Properties: { Path: '/g/' } },
      U: { Type: 'AWS::IAM::User', Properties: { Groups: [{ Ref: 'G' }] } },
      GP: { Type: 'AWS::IAM::GroupPolicy', Properties: { GroupName: { Ref: 'G' }, PolicyName: 'p', PolicyDocument: doc } },
      UP: { Type: 'AWS::IAM::UserPolicy', Properties: { UserName: { Ref: 'U' }, PolicyName: 'p', PolicyDocument: doc } },
    }));
    const ops = Object.fromEntries(p.ops.map((o) => [`${o.op} ${o.id}`, o.input]));
    expect(ops['CreateOpenIDConnectProvider O']).toEqual({ Url: 'https://e.com', ClientIDList: ['a'], ThumbprintList: ['f'.repeat(40)] });
    expect(ops['CreateServiceLinkedRole S']).toEqual({ AWSServiceName: 'elasticloadbalancing.amazonaws.com' });
    expect(ops['AddUserToGroup U']).toEqual({ UserName: nameToken('U'), GroupName: nameToken('G') });
    expect(ops['PutGroupPolicy GP'].GroupName).toBe(nameToken('G'));
    expect(ops['PutUserPolicy UP'].UserName).toBe(nameToken('U'));
  });

  test('unknown fields, other intrinsics, other resource types and a policy attached to nothing are mapper errors', () => {
    expect(() => plan(tpl({ R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: trust, Nope: 1 } } }))).toThrow(MapperError);
    expect(() => plan(tpl({ R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: trust, RoleName: { Ref: 'P' } } } }))).toThrow(MapperError);
    expect(() => plan(tpl({ R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: trust, MaxSessionDuration: 1.5 } } }))).toThrow(MapperError);
    expect(() => plan(tpl({ R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { 'Fn::If': ['C', trust, trust] } } } }))).toThrow(MapperError);
    expect(() => plan(tpl({ U: { Type: 'AWS::IAM::User', Properties: { LoginProfile: { Password: 'x' } } } }))).toThrow(MapperError);
    expect(() => plan(tpl({ T: { Type: 'AWS::SNS::Topic' } }))).toThrow(MapperError);
    expect(() => plan(tpl({ P: { Type: 'AWS::IAM::Policy', Properties: { PolicyName: 'p', PolicyDocument: doc } } }))).toThrow(MapperError);
    expect(() => plan(tpl({ P: { Type: 'AWS::IAM::Policy', Properties: { PolicyName: 'p', PolicyDocument: doc, Roles: [{ Ref: 'Missing' }] } } }))).toThrow(MapperError);
    expect(() => plan({ Resources: {} })).toThrow(MapperError);
  });

  test('the bench probe (custom resource, its function and that function\'s own role) is dropped, nothing else', () => {
    const res = {
      O: { Type: 'AWS::IAM::OIDCProvider', Properties: { Url: 'https://e.com' } },
      Probe: { Type: 'Custom::CdkpfProbe', Properties: { ServiceToken: { 'Fn::GetAtt': ['Fn', 'Arn'] } } },
      Fn: { Type: 'AWS::Lambda::Function', Properties: { Role: { 'Fn::GetAtt': ['ProbeRole', 'Arn'] } } },
      ProbeRole: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: trust } },
    };
    expect(Object.keys(withoutProbes(res))).toEqual(['O']);
    expect(() => plan(tpl({ ...res, Fn2: { Type: 'AWS::Lambda::Function' } }))).toThrow(MapperError);
  });

  test('documents read back URL-encoded or plain', () => {
    expect(decodeDoc(encodeURIComponent(JSON.stringify(doc)))).toEqual(doc);
    expect(decodeDoc(JSON.stringify(doc))).toEqual(doc);
    expect(decodeDoc('not json')).toBe('not json');
  });

  test('a document of an exact IAM size (whitespace not counted)', () => {
    for (const n of [2048, 6144, 10241]) expect(JSON.stringify(docOfSize(n)).length).toBe(n);
  });

  test('selects every IAM rule and finds trust and identity documents', () => {
    expect(iamRole.selectRules(['pf-iam-policy-version', 'pf-s3-bucket-name', 'pf-iam-name-format'])).toEqual(['pf-iam-name-format', 'pf-iam-policy-version']);
    const at = docsOf(tpl({ R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: trust, Policies: [{ PolicyName: 'p', PolicyDocument: doc }] } } }));
    expect(at).toEqual([
      { path: ['Resources', 'R', 'Properties', 'AssumeRolePolicyDocument'], trust: true },
      { path: ['Resources', 'R', 'Properties', 'Policies', 0, 'PolicyDocument'], trust: false },
    ]);
  });

  test('every target rule maps, and the mutants cover the policy grammar', () => {
    const dir = path.join(__dirname, '..', 'rules', 'iam');
    const ids = fs.readdirSync(dir).filter((d: string) => d.startsWith('pf-iam-'));
    expect(ids.length).toBeGreaterThanOrEqual(40);
    const seen: string[] = [];
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(dir, id, 'templates', `${k}.template.json`), 'utf8'));
      for (const k of ['pass', 'fail']) expect(() => iamRole.toApiInput(read(k))).not.toThrow();
      for (const [, t] of iamRole.mutants(id, read('pass'), read('fail'))) {
        try { seen.push(JSON.stringify(iamRole.toApiInput(t))); } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
    }
    const has = (s: string) => seen.some((x) => x.includes(s));
    for (const s of ['\\"Effect\\":\\"allow\\"', '\\"Action\\":\\"s3GetObject\\"', '\\"Resource\\":\\"arn:aws:s3:us-east-1::cdkpf-b\\"', '\\"Sid\\":\\"a b\\"',
      '\\"StringEqual\\"', '\\"Service\\":\\"*.amazonaws.com\\"', '\\"Principal\\":\\"*\\"', '\\"NotPrincipal\\"', '"op":"AddRoleToInstanceProfile"',
      '"Path":"/aws-service-role/"', '"MaxSessionDuration":43201', '"op":"CreateServiceLinkedRole"', '"ClientIDList":[', 'http://example.com']) {
      expect([s, has(s)]).toEqual([s, true]);
    }
  });
});
