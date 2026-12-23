/**
 * ルールのうち、fail/pass フィクスチャ 1 枚では踏めない分岐を直接固定するテスト。
 * 全ルール共通の表（fail で鳴る / pass で黙る / 重複ガード）は test/rule-table.ts と
 * そこに乗る test/rules.shard*.test.ts の担当。
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { type Diagnostic, diagnose, diagnoseTemplate, engine } from './rule-table';
import { prune } from '../src/private/enforce';
import { BUNDLED_RULES } from '../src/rules.generated';

test('engine is resolvable (bundled in aws-cdk-lib)', () => {
  expect(engine).toBeDefined();
});


describe('delegation to built-in rules', () => {
  test('a dangling StartAt is left to engine rule E3601 (not duplicated)', () => {
    const tpl = {
      Resources: {
        SM: {
          Type: 'AWS::StepFunctions::StateMachine',
          Properties: {
            RoleArn: 'arn:aws:iam::123456789012:role/service-role/StatesExecutionRole',
            DefinitionString: JSON.stringify({ StartAt: 'MISSING', States: { A: { Type: 'Succeed' } } }),
          },
        },
      },
    };
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'cdk-preflight-rules-')), 'startat.template.json');
    fs.writeFileSync(file, JSON.stringify(tpl));
    const ds = diagnose(file);
    // エンジン組み込みの E3601（ERROR/CFN_LINT）が StartAt の参照切れを検出する
    expect(ds.some((d) => d.ruleId === 'E3601' && d.severity === 'ERROR')).toBe(true);
    // 自前ルールは StartAt を重複報告しない（Next/Default/Choices 専任 = 重複ガード方針）
    expect(ds.filter((d) => d.source === 'CUSTOM')).toHaveLength(0);
  });
});

/**
 * CloudFront ルールのうち、fail フィクスチャ 1 枚では踏めない分岐と、
 * このパック固有の武器（デプロイ先リージョンの解決）を直接固定するテスト。
 */
describe('cloudfront rules', () => {
  const originS3 = {
    Id: 'origin1',
    DomainName: 'bucket.s3.us-east-1.amazonaws.com',
    S3OriginConfig: { OriginAccessIdentity: '' },
  };
  const distribution = (config: Record<string, unknown>) => ({
    Resources: {
      Dist: {
        Type: 'AWS::CloudFront::Distribution',
        Properties: {
          DistributionConfig: {
            Enabled: true,
            Origins: [originS3],
            DefaultCacheBehavior: {
              TargetOriginId: 'origin1',
              ViewerProtocolPolicy: 'allow-all',
              ForwardedValues: { QueryString: false },
            },
            ...config,
          },
        },
      },
    },
  });
  const edgeAssociation = (arn: unknown) => distribution({
    DefaultCacheBehavior: {
      TargetOriginId: 'origin1',
      ViewerProtocolPolicy: 'allow-all',
      ForwardedValues: { QueryString: false },
      LambdaFunctionAssociations: [{ EventType: 'viewer-request', LambdaFunctionARN: arn }],
    },
  });
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  describe('pf-cloudfront-edge-lambda-region', () => {
    // このパックにしか書けない検査の本体: CDK が組み立てる ARN は
    // {"Ref": "AWS::Region"} 入りの Fn::Join なので、L2 も cfn-lint も
    // リージョンを知りようがない。プラグイン経由で渡る実リージョンで解決する。
    const joinedArn = {
      'Fn::Join': ['', [
        'arn:', { Ref: 'AWS::Partition' }, ':lambda:', { Ref: 'AWS::Region' }, ':',
        { Ref: 'AWS::AccountId' }, ':function:edge-auth:3',
      ]],
    };

    test('resolves AWS::Region and fires when the stack is not in us-east-1', () => {
      const ds = diagnoseTemplate(edgeAssociation(joinedArn), 'ap-northeast-1');
      const mine = ds.filter((d) => d.ruleId === 'pf-cloudfront-edge-lambda-region');
      expect(mine).toHaveLength(1);
      expect(mine[0].message).toContain('ap-northeast-1');
    });

    test('the same template is clean when the stack is in us-east-1', () => {
      const ds = diagnoseTemplate(edgeAssociation(joinedArn), 'us-east-1');
      expect(ids(ds)).not.toContain('pf-cloudfront-edge-lambda-region');
    });

    test('an ARN that stays unresolved (cross-stack GetAtt) is skipped, not guessed at', () => {
      const tpl: any = edgeAssociation({ 'Fn::GetAtt': ['Ver', 'FunctionArn'] });
      tpl.Resources.Ver = {
        Type: 'AWS::Lambda::Version',
        Properties: { FunctionName: 'edge-auth' },
      };
      expect(ids(diagnoseTemplate(tpl, 'ap-northeast-1'))).toHaveLength(0);
    });

    test('fires on an additional cache behavior, not just the default one', () => {
      const ds = diagnoseTemplate(distribution({
        CacheBehaviors: [{
          PathPattern: '/api/*',
          TargetOriginId: 'origin1',
          ViewerProtocolPolicy: 'allow-all',
          ForwardedValues: { QueryString: false },
          LambdaFunctionAssociations: [{
            EventType: 'origin-request',
            LambdaFunctionARN: 'arn:aws:lambda:eu-west-1:123456789012:function:edge-auth:3',
          }],
        }],
      }), 'us-east-1');
      const mine = ds.filter((d) => d.ruleId === 'pf-cloudfront-edge-lambda-region');
      expect(mine).toHaveLength(1);
      expect(mine[0].message).toContain('eu-west-1');
    });
  });

  describe('pf-cloudfront-edge-lambda-version', () => {
    test('rejects an alias qualifier', () => {
      const ds = diagnoseTemplate(edgeAssociation('arn:aws:lambda:us-east-1:123456789012:function:edge-auth:live'));
      const mine = ds.filter((d) => d.ruleId === 'pf-cloudfront-edge-lambda-version');
      expect(mine).toHaveLength(1);
      expect(mine[0].message).toContain('live');
    });

    test('rejects $LATEST', () => {
      const ds = diagnoseTemplate(edgeAssociation('arn:aws:lambda:us-east-1:123456789012:function:edge-auth:$LATEST'));
      expect(ids(ds)).toContain('pf-cloudfront-edge-lambda-version');
    });

    test('accepts a numeric version qualifier', () => {
      const ds = diagnoseTemplate(edgeAssociation('arn:aws:lambda:us-east-1:123456789012:function:edge-auth:12'));
      expect(ids(ds)).toHaveLength(0);
    });
  });

  describe('pf-cloudfront-cached-methods-subset', () => {
    test('fires when AllowedMethods is omitted and CachedMethods exceeds the GET/HEAD default', () => {
      const ds = diagnoseTemplate(distribution({
        DefaultCacheBehavior: {
          TargetOriginId: 'origin1',
          ViewerProtocolPolicy: 'allow-all',
          ForwardedValues: { QueryString: false },
          CachedMethods: ['GET', 'HEAD', 'OPTIONS'],
        },
      }));
      expect(ids(ds)).toContain('pf-cloudfront-cached-methods-subset');
    });
  });

  describe('pf-cloudfront-wafv2-webacl-scope', () => {
    test('leaves a WAF Classic web ACL id alone', () => {
      const ds = diagnoseTemplate(distribution({ WebACLId: 'a1b2c3d4-5678-90ab-cdef-EXAMPLE11111' }));
      expect(ids(ds)).toHaveLength(0);
    });

    // CloudFront checks the ARN's scope segment, not its region, so a REGIONAL
    // web ACL that happens to live in us-east-1 is rejected just the same.
    test('fires on a REGIONAL web ACL created in us-east-1', () => {
      const ds = diagnoseTemplate(distribution({
        WebACLId: 'arn:aws:wafv2:us-east-1:123456789012:regional/webacl/app/1a2b3c4d-5e6f-7890-abcd-ef1234567890',
      }));
      expect(ids(ds)).toContain('pf-cloudfront-wafv2-webacl-scope');
    });
  });
});

describe('route53 rules', () => {
  const record = (props: Record<string, unknown>) => ({
    Resources: {
      Rec: {
        Type: 'AWS::Route53::RecordSet',
        Properties: {
          HostedZoneId: 'Z1234567890ABC',
          Name: 'www.example.org.',
          Type: 'A',
          ...props,
        },
      },
    },
  });
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  describe('pf-route53-apex-cname', () => {
    // E3023 は HostedZoneName リテラル形しか見ない。CDK L2 が吐く
    // HostedZoneId {Ref} 形はこのルールだけが apex を判定できる。
    const zoneAndCname = (recName: string) => ({
      Resources: {
        Zone: { Type: 'AWS::Route53::HostedZone', Properties: { Name: 'example.org.' } },
        Rec: {
          Type: 'AWS::Route53::RecordSet',
          Properties: {
            HostedZoneId: { Ref: 'Zone' },
            Name: recName,
            Type: 'CNAME',
            ResourceRecords: ['target.example.net.'],
            TTL: '300',
          },
        },
      },
    });

    test('normalizes the trailing dot when comparing names', () => {
      const ds = diagnoseTemplate(zoneAndCname('example.org'));
      expect(ids(ds)).toContain('pf-route53-apex-cname');
    });

    test('stays silent when the zone lives outside the template', () => {
      const ds = diagnoseTemplate(record({ Type: 'CNAME', ResourceRecords: ['target.example.net.'], TTL: '300' }));
      expect(ids(ds)).toHaveLength(0);
    });
  });

  describe('pf-route53-set-identifier-pairing', () => {
    test('fires when SetIdentifier has no routing policy', () => {
      const ds = diagnoseTemplate(record({ ResourceRecords: ['192.0.2.1'], TTL: '300', SetIdentifier: 'one' }));
      expect(ids(ds)).toContain('pf-route53-set-identifier-pairing');
    });

    test('AZAffinity is a routing policy: a record set that uses it is not "no policy", and it is exclusive with the others', () => {
      const az = { LocationType: 'AvailabilityZone', LocationId: 'use1-az1' };
      const base = { ResourceRecords: ['192.0.2.1'], TTL: '60' };
      expect(ids(diagnoseTemplate(record({ ...base, SetIdentifier: 'one', AZAffinity: az })))).toHaveLength(0);
      expect(ids(diagnoseTemplate(record({ ...base, AZAffinity: az })))).toContain('pf-route53-set-identifier-pairing');
      expect(ids(diagnoseTemplate(record({ ...base, SetIdentifier: 'one', AZAffinity: az, Weight: 1 }))))
        .toContain('pf-route53-routing-policy-exclusive');
    });

    test('MultiValueAnswer: false counts as written: SetIdentifier + false is pf-route53-multivalue-false, not "no policy"', () => {
      // CloudFormation forwards the false; Route 53 answers "The MultiRecordAnswer boolean may not be false if present" (2026-12-09)
      const ds = diagnoseTemplate(record({
        ResourceRecords: ['192.0.2.1'], TTL: '300', SetIdentifier: 'one', MultiValueAnswer: false,
      }));
      expect(ids(ds)).toContain('pf-route53-multivalue-false');
      expect(ids(ds)).not.toContain('pf-route53-set-identifier-pairing');
      expect(ids(ds)).not.toContain('pf-route53-routing-policy-exclusive');
    });
  });

  describe('pf-route53-record-type-routing-policy', () => {
    test('fires on a multivalue CNAME', () => {
      const ds = diagnoseTemplate(record({
        Type: 'CNAME',
        ResourceRecords: ['target.example.net.'],
        TTL: '300',
        MultiValueAnswer: true,
        SetIdentifier: 'one',
      }));
      expect(ids(ds)).toContain('pf-route53-record-type-routing-policy');
    });
  });

  describe('pf-route53-record-value-source', () => {
    test('fires when TTL is present but ResourceRecords is missing', () => {
      const ds = diagnoseTemplate(record({ TTL: '300' }));
      expect(ids(ds)).toContain('pf-route53-record-value-source');
    });

    test('fires when ResourceRecords is present but TTL is missing', () => {
      const ds = diagnoseTemplate(record({ ResourceRecords: ['192.0.2.1'] }));
      expect(ids(ds)).toContain('pf-route53-record-value-source');
    });

    test('a TTL supplied through a template parameter is treated as present', () => {
      const ds = diagnoseTemplate({
        Parameters: { Ttl: { Type: 'String', Default: '300' } },
        ...record({ ResourceRecords: ['192.0.2.1'], TTL: { Ref: 'Ttl' } }),
      });
      expect(ids(ds)).not.toContain('pf-route53-record-value-source');
    });
  });

  describe('pf-route53-alias-cloudfront-zone-id', () => {
    test('normalizes a trailing dot on the DNS name', () => {
      const ds = diagnoseTemplate(record({
        AliasTarget: { DNSName: 'd111111abcdef8.cloudfront.net.', HostedZoneId: 'Z14GRHDCWA56QT' },
      }));
      expect(ids(ds)).toContain('pf-route53-alias-cloudfront-zone-id');
    });

    test('leaves non-CloudFront alias targets alone', () => {
      const ds = diagnoseTemplate(record({
        AliasTarget: { DNSName: 'my-lb-123.ap-northeast-1.elb.amazonaws.com', HostedZoneId: 'Z14GRHDCWA56QT' },
      }));
      expect(ids(ds)).toHaveLength(0);
    });
  });
});

describe('dynamodb rules', () => {
  const table = (props: Record<string, unknown>) => ({
    Resources: { T: { Type: 'AWS::DynamoDB::Table', Properties: props } },
  });
  const AD = (...names: string[]) => names.map((n) => ({ AttributeName: n, AttributeType: 'S' }));
  const KS = (...pairs: [string, string][]) => pairs.map(([n, t]) => ({ AttributeName: n, KeyType: t }));
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  describe('pf-dynamodb-key-schema-shape', () => {
    test('fires on two HASH elements', () => {
      const ds = diagnoseTemplate(table({
        AttributeDefinitions: AD('pk', 'sk'), KeySchema: KS(['pk', 'HASH'], ['sk', 'HASH']), BillingMode: 'PAY_PER_REQUEST',
      }));
      expect(ids(ds)).toContain('pf-dynamodb-key-schema-shape');
    });

    test('fires on three key elements', () => {
      const ds = diagnoseTemplate(table({
        AttributeDefinitions: AD('pk', 'sk', 'x'),
        KeySchema: KS(['pk', 'HASH'], ['sk', 'RANGE'], ['x', 'RANGE']),
        BillingMode: 'PAY_PER_REQUEST',
      }));
      expect(ids(ds)).toContain('pf-dynamodb-key-schema-shape');
    });
  });

  describe('pf-dynamodb-resource-policy-statement', () => {
    const withAction = (action: unknown) => diagnoseTemplate(table({
      AttributeDefinitions: AD('pk'),
      KeySchema: KS(['pk', 'HASH']),
      BillingMode: 'PAY_PER_REQUEST',
      ResourcePolicy: {
        PolicyDocument: {
          Version: '2012-10-17',
          Statement: [{ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::111111111111:root' }, Action: action, Resource: '*' }],
        },
      },
    }));

    test('fires on a foreign action inside an Action list', () => {
      expect(ids(withAction(['dynamodb:GetItem', 'sqs:SendMessage']))).toContain('pf-dynamodb-resource-policy-statement');
    });

    test('stays silent on dynamodb actions in any case, on a wildcard and on a reference', () => {
      for (const a of [['dynamodb:GetItem', 'DynamoDB:PutItem'], 'dynamodb:*', '*', { 'Fn::ImportValue': 'Actions' }]) {
        expect(ids(withAction(a))).not.toContain('pf-dynamodb-resource-policy-statement');
      }
    });
  });

  describe('pf-dynamodb-lsi-shape', () => {
    test('fires when the LSI hash key differs from the table hash key', () => {
      const ds = diagnoseTemplate(table({
        AttributeDefinitions: AD('pk', 'sk', 'other'),
        KeySchema: KS(['pk', 'HASH'], ['sk', 'RANGE']),
        BillingMode: 'PAY_PER_REQUEST',
        LocalSecondaryIndexes: [{ IndexName: 'lsi1', KeySchema: KS(['other', 'HASH'], ['sk', 'RANGE']), Projection: { ProjectionType: 'ALL' } }],
      }));
      expect(ids(ds)).toContain('pf-dynamodb-lsi-shape');
    });
  });

  describe('pf-dynamodb-attribute-definitions-usage', () => {
    test('stays silent when a key attribute name is unresolvable', () => {
      const ds = diagnoseTemplate(table({
        AttributeDefinitions: AD('pk', 'maybeUsed'),
        KeySchema: [{ AttributeName: { 'Fn::ImportValue': 'SharedKeyName' }, KeyType: 'HASH' }],
        BillingMode: 'PAY_PER_REQUEST',
      }));
      expect(ids(ds)).not.toContain('pf-dynamodb-attribute-definitions-usage');
    });

    test('counts an attribute used only by an LSI as used', () => {
      const ds = diagnoseTemplate(table({
        AttributeDefinitions: AD('pk', 'sk', 'alt'),
        KeySchema: KS(['pk', 'HASH'], ['sk', 'RANGE']),
        BillingMode: 'PAY_PER_REQUEST',
        LocalSecondaryIndexes: [{ IndexName: 'lsi1', KeySchema: KS(['pk', 'HASH'], ['alt', 'RANGE']), Projection: { ProjectionType: 'ALL' } }],
      }));
      expect(ids(ds)).toHaveLength(0);
    });
  });

  describe('pf-dynamodb-gsi-billing-throughput', () => {
    test('fires when a PROVISIONED-by-default table has a GSI without throughput', () => {
      const ds = diagnoseTemplate(table({
        AttributeDefinitions: AD('pk', 'g'),
        KeySchema: KS(['pk', 'HASH']),
        ProvisionedThroughput: { ReadCapacityUnits: 1, WriteCapacityUnits: 1 },
        GlobalSecondaryIndexes: [{ IndexName: 'gsi1', KeySchema: KS(['g', 'HASH']), Projection: { ProjectionType: 'ALL' } }],
      }));
      expect(ids(ds)).toContain('pf-dynamodb-gsi-billing-throughput');
    });
  });

  describe('pf-dynamodb-gsi-projection-nonkey', () => {
    test('fires on ALL with NonKeyAttributes', () => {
      const ds = diagnoseTemplate(table({
        AttributeDefinitions: AD('pk', 'g'),
        KeySchema: KS(['pk', 'HASH']),
        BillingMode: 'PAY_PER_REQUEST',
        GlobalSecondaryIndexes: [{ IndexName: 'gsi1', KeySchema: KS(['g', 'HASH']), Projection: { ProjectionType: 'ALL', NonKeyAttributes: ['extra'] } }],
      }));
      expect(ids(ds)).toContain('pf-dynamodb-gsi-projection-nonkey');
    });
  });

  describe('pf-dynamodb-duplicate-index-name', () => {
    test('fires on duplicate LSI names', () => {
      const ds = diagnoseTemplate(table({
        AttributeDefinitions: AD('pk', 'sk', 'a', 'b'),
        KeySchema: KS(['pk', 'HASH'], ['sk', 'RANGE']),
        BillingMode: 'PAY_PER_REQUEST',
        LocalSecondaryIndexes: [
          { IndexName: 'lsi1', KeySchema: KS(['pk', 'HASH'], ['a', 'RANGE']), Projection: { ProjectionType: 'ALL' } },
          { IndexName: 'lsi1', KeySchema: KS(['pk', 'HASH'], ['b', 'RANGE']), Projection: { ProjectionType: 'ALL' } },
        ],
      }));
      expect(ids(ds)).toContain('pf-dynamodb-duplicate-index-name');
    });
  });
});

describe('deploy_region rules', () => {
  const globalTable = (region: string) => ({
    Resources: {
      GT: {
        Type: 'AWS::DynamoDB::GlobalTable',
        Properties: {
          AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }],
          KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
          BillingMode: 'PAY_PER_REQUEST',
          StreamSpecification: { StreamViewType: 'NEW_AND_OLD_IMAGES' },
          Replicas: [{ Region: region }],
        },
      },
    },
  });
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  test('replica rule fires only when the deploy region is missing from Replicas', () => {
    expect(ids(diagnoseTemplate(globalTable('us-east-1'), 'ap-northeast-1')))
      .toContain('pf-dynamodb-global-table-replica-region');
    expect(ids(diagnoseTemplate(globalTable('ap-northeast-1'), 'ap-northeast-1')))
      .toHaveLength(0);
  });

  // deploy_region 未注入（リージョン不明）ではリージョン依存ルールは沈黙する。
  // data 参照が undefined に評価されるだけでコンパイルは通ることの回帰テスト。
  test('both rules stay silent without deploy_region injection', () => {
    const ds = diagnoseTemplate(globalTable('us-east-1'));
    expect(ids(ds)).toHaveLength(0);
    const kinesis = {
      Resources: {
        T: {
          Type: 'AWS::DynamoDB::Table',
          Properties: {
            AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }],
            KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
            BillingMode: 'PAY_PER_REQUEST',
            KinesisStreamSpecification: { StreamArn: 'arn:aws:kinesis:eu-west-1:123456789012:stream/x' },
          },
        },
      },
    };
    expect(ids(diagnoseTemplate(kinesis))).toHaveLength(0);
  });

  test('kinesis rule compares the ARN region against the deploy region', () => {
    const kinesis = (arnRegion: string) => ({
      Resources: {
        T: {
          Type: 'AWS::DynamoDB::Table',
          Properties: {
            AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }],
            KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
            BillingMode: 'PAY_PER_REQUEST',
            KinesisStreamSpecification: { StreamArn: `arn:aws:kinesis:${arnRegion}:123456789012:stream/x` },
          },
        },
      },
    });
    expect(ids(diagnoseTemplate(kinesis('us-east-1'), 'ap-northeast-1')))
      .toContain('pf-dynamodb-kinesis-stream-region');
    expect(ids(diagnoseTemplate(kinesis('ap-northeast-1'), 'ap-northeast-1')))
      .toHaveLength(0);
  });

  test('replica rule skips when a replica region is unresolvable', () => {
    const t = {
      Resources: {
        GT: {
          Type: 'AWS::DynamoDB::GlobalTable',
          Properties: {
            AttributeDefinitions: [{ AttributeName: 'pk', AttributeType: 'S' }],
            KeySchema: [{ AttributeName: 'pk', KeyType: 'HASH' }],
            BillingMode: 'PAY_PER_REQUEST',
            StreamSpecification: { StreamViewType: 'NEW_AND_OLD_IMAGES' },
            Replicas: [{ Region: { 'Fn::ImportValue': 'ReplicaRegion' } }],
          },
        },
      },
    };
    expect(ids(diagnoseTemplate(t, 'ap-northeast-1'))).toHaveLength(0);
  });

  /**
   * issue #395: Cognito が受け付ける SES のリージョンはプールのリージョンで決まる
   * （開発者ガイド "Amazon SES email configuration Regions" の表）。2026-11-25 に実デプロイで
   * 確かめた振る舞いを固定する。メール（EmailConfiguration）とリスク通知（NotifyConfiguration）は
   * 同じ答えを返したので、両方のルールが _pf_coglib_ses_region_bad を使う。
   */
  describe('cognito SES SourceArn rules follow the pool Region (#395)', () => {
    const EMAIL = 'pf-cognito-email-sourcearn-region';
    const RISK = 'pf-cognito-risk-notify-source-arn-region';
    const arn = (region: string) => ({
      'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, `:ses:${region}:123456789012:identity/example.com`]],
    });
    const pool = (sourceArn: unknown, sendingAccount = 'DEVELOPER') => ({
      Resources: {
        Pool: {
          Type: 'AWS::Cognito::UserPool',
          Properties: { EmailConfiguration: { EmailSendingAccount: sendingAccount, From: 'noreply@example.com', SourceArn: sourceArn } },
        },
      },
    });
    const risk = (sourceArn: unknown) => ({
      Resources: {
        P: { Type: 'AWS::Cognito::UserPool', Properties: {} },
        X: {
          Type: 'AWS::Cognito::UserPoolRiskConfigurationAttachment',
          Properties: {
            UserPoolId: { Ref: 'P' },
            ClientId: 'ALL',
            AccountTakeoverRiskConfiguration: {
              NotifyConfiguration: { SourceArn: sourceArn },
              Actions: { HighAction: { EventAction: 'BLOCK', Notify: true } },
            },
          },
        },
      },
    });

    test('an identity in the pool Region is accepted (backwards compatible and in-Region-only pools)', () => {
      expect(ids(diagnoseTemplate(pool(arn('ap-northeast-1')), 'ap-northeast-1'))).not.toContain(EMAIL);
      expect(ids(diagnoseTemplate(pool(arn('us-west-1')), 'us-west-1'))).not.toContain(EMAIL);
      expect(ids(diagnoseTemplate(risk(arn('ap-northeast-1')), 'ap-northeast-1'))).not.toContain(RISK);
    });

    test('a backwards compatible pool also takes the three older Regions', () => {
      expect(ids(diagnoseTemplate(pool(arn('us-east-1')), 'ap-northeast-1'))).not.toContain(EMAIL);
      expect(ids(diagnoseTemplate(risk(arn('eu-west-1')), 'ap-northeast-1'))).not.toContain(RISK);
    });

    test('an in-Region-only pool rejects the three older Regions', () => {
      expect(ids(diagnoseTemplate(pool(arn('us-east-1')), 'us-west-1'))).toContain(EMAIL);
      expect(ids(diagnoseTemplate(pool(arn('us-east-1')), 'eu-west-3'))).toContain(EMAIL);
      expect(ids(diagnoseTemplate(risk(arn('us-east-1')), 'us-west-1'))).toContain(RISK);
    });

    test('a wildcard Region is accepted only for an alternate-Region pool', () => {
      const wildcard = 'arn:aws:ses:*:123456789012:identity/example.com';
      expect(ids(diagnoseTemplate(pool(wildcard, 'COGNITO_DEFAULT'), 'ap-east-1'))).not.toContain(EMAIL);
      expect(ids(diagnoseTemplate(pool(wildcard, 'COGNITO_DEFAULT'), 'us-east-1'))).toContain(EMAIL);
      expect(ids(diagnoseTemplate(pool(wildcard), 'ap-northeast-1'))).toContain(EMAIL);
    });

    test('an alternate-Region pool takes its listed Regions', () => {
      expect(ids(diagnoseTemplate(pool(arn('eu-central-1')), 'me-central-1'))).not.toContain(EMAIL);
    });

    test('stays silent when the deploy Region is unknown', () => {
      expect(ids(diagnoseTemplate(pool('arn:aws:ses:ap-northeast-1:123456789012:identity/example.com')))).not.toContain(EMAIL);
      expect(ids(diagnoseTemplate(risk('arn:aws:ses:ap-northeast-1:123456789012:identity/example.com')))).not.toContain(RISK);
    });

    test('still fires on an identity in a Region the pool cannot use', () => {
      expect(ids(diagnoseTemplate(pool(arn('ap-northeast-1')), 'us-east-1'))).toContain(EMAIL);
      expect(ids(diagnoseTemplate(pool(arn('ap-southeast-2')), 'ap-northeast-1'))).toContain(EMAIL);
      expect(ids(diagnoseTemplate(risk(arn('ap-southeast-2')), 'ap-northeast-1'))).toContain(RISK);
    });
  });
});

describe('ecs task definition rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  const td = (props: Record<string, unknown>, parameters?: Record<string, unknown>) => ({
    ...(parameters ? { Parameters: parameters } : {}),
    Resources: { TD: { Type: 'AWS::ECS::TaskDefinition', Properties: props } },
  });
  const APP = { Name: 'app', Image: 'public.ecr.aws/nginx/nginx:latest', Essential: true };

  describe('pf-ecs-container-memory-required', () => {
    test('skips when task Memory is present but unresolvable (Ref without default)', () => {
      // `not resolve(...)` would fire here — the input.resources absence proof must not
      const t = td(
        { Memory: { Ref: 'MemParam' }, ContainerDefinitions: [APP] },
        { MemParam: { Type: 'String' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-ecs-fargate-task-cpu-memory', () => {
    test('fires once per missing task-level setting', () => {
      const t = td({
        RequiresCompatibilities: ['FARGATE'],
        NetworkMode: 'awsvpc',
        ContainerDefinitions: [{ ...APP, Memory: 512 }],
      });
      const got = ids(diagnoseTemplate(t));
      expect(got).toHaveLength(2);
      expect(new Set(got)).toEqual(new Set(['pf-ecs-fargate-task-cpu-memory']));
    });

    test('skips when Cpu and Memory are present but unresolvable', () => {
      const t = td(
        {
          RequiresCompatibilities: ['FARGATE'],
          NetworkMode: 'awsvpc',
          Cpu: { Ref: 'CpuParam' },
          Memory: { Ref: 'MemParam' },
          ContainerDefinitions: [{ ...APP, Memory: 512 }],
        },
        { CpuParam: { Type: 'String' }, MemParam: { Type: 'String' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-ecs-fargate-network-mode', () => {
    test('not-set block skips when NetworkMode is a Ref without default', () => {
      const t = td(
        {
          RequiresCompatibilities: ['FARGATE'],
          NetworkMode: { Ref: 'NmParam' },
          Cpu: '256',
          Memory: '512',
          ContainerDefinitions: [APP],
        },
        { NmParam: { Type: 'String' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-ecs-container-definitions-empty', () => {
    test('fires when ContainerDefinitions is absent entirely (bench e06b)', () => {
      const t = td({ Cpu: '256' });
      expect(ids(diagnoseTemplate(t))).toContain('pf-ecs-container-definitions-empty');
    });
  });

  describe('pf-ecs-essential-container', () => {
    test('skips when one Essential is unresolvable — absence of an essential container is unproven', () => {
      const t = td(
        {
          ContainerDefinitions: [
            { ...APP, Essential: false, Memory: 256 },
            { Name: 'b', Image: 'public.ecr.aws/nginx/nginx:latest', Essential: { Ref: 'EssParam' }, Memory: 256 },
          ],
        },
        { EssParam: { Type: 'String' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-ecs-duplicate-container-names', () => {
    test('skips Ref-valued names — only literal duplicates are provable', () => {
      const t = td(
        {
          ContainerDefinitions: [
            { Name: { Ref: 'NameParam' }, Image: 'x', Essential: true, Memory: 256 },
            { Name: { Ref: 'NameParam' }, Image: 'x', Essential: false, Memory: 256 },
          ],
        },
        { NameParam: { Type: 'String' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-ecs-container-memory-over-task', () => {
    test('skips when the task Memory is unresolvable', () => {
      const t = td(
        {
          Memory: { Ref: 'MemParam' },
          ContainerDefinitions: [{ ...APP, Memory: 1024 }],
        },
        { MemParam: { Type: 'String' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-ecs-container-memory-reservation', () => {
    test('coerces string-typed numbers before comparing', () => {
      const t = td({ ContainerDefinitions: [{ ...APP, Memory: '256', MemoryReservation: '512' }] });
      expect(ids(diagnoseTemplate(t))).toContain('pf-ecs-container-memory-reservation');
    });
  });
});

/**
 * issue #392: `to_number(null)` は 0 になる。省略できる数値を `object.get(x, k, null)` で読むと、
 * 省略したプロパティが 0 として比較されて誤検知していた。省略時は AWS 側の既定値が使われる。
 */
describe('an omitted optional number is not read as 0 (#392)', () => {
  const customIds = (tpl: unknown) => diagnoseTemplate(tpl).filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const APP = { Name: 'app', Image: 'public.ecr.aws/nginx/nginx:latest', Essential: true };
  const vpn = (tunnel: Record<string, unknown>) => ({
    Resources: {
      Cgw: { Type: 'AWS::EC2::CustomerGateway', Properties: { BgpAsn: 65000, IpAddress: '203.0.113.9', Type: 'ipsec.1' } },
      Vgw: { Type: 'AWS::EC2::VPNGateway', Properties: { Type: 'ipsec.1' } },
      Vpn: {
        Type: 'AWS::EC2::VPNConnection',
        Properties: {
          Type: 'ipsec.1',
          CustomerGatewayId: { Ref: 'Cgw' },
          VpnGatewayId: { Ref: 'Vgw' },
          StaticRoutesOnly: true,
          VpnTunnelOptionsSpecifications: [tunnel],
        },
      },
    },
  });

  test.each([
    ['pf-ecs-container-memory-reservation', 'MemoryReservation without container Memory (FargateTaskDefinition + memoryReservationMiB)', {
      Resources: {
        TD: {
          Type: 'AWS::ECS::TaskDefinition',
          Properties: {
            RequiresCompatibilities: ['FARGATE'],
            NetworkMode: 'awsvpc',
            Cpu: '1024',
            Memory: '2048',
            ContainerDefinitions: [{ ...APP, MemoryReservation: 512 }],
          },
        },
      },
    }],
    ['pf-ecs-host-network-host-port-mismatch', 'host network mode with HostPort omitted', {
      Resources: {
        TD: {
          Type: 'AWS::ECS::TaskDefinition',
          Properties: { NetworkMode: 'host', ContainerDefinitions: [{ ...APP, Memory: 512, PortMappings: [{ ContainerPort: 80 }] }] },
        },
      },
    }],
    ['pf-cloudfront-ttl-order', 'MinTTL set, DefaultTTL and MaxTTL omitted', {
      Resources: {
        Dist: {
          Type: 'AWS::CloudFront::Distribution',
          Properties: {
            DistributionConfig: {
              Enabled: true,
              Origins: [{ Id: 'o', DomainName: 'example.com', CustomOriginConfig: { OriginProtocolPolicy: 'https-only' } }],
              DefaultCacheBehavior: {
                TargetOriginId: 'o',
                ViewerProtocolPolicy: 'allow-all',
                ForwardedValues: { QueryString: false },
                MinTTL: 60,
              },
            },
          },
        },
      },
    }],
    ['pf-elbv2-lb-idle-timeout-range', 'idle_timeout.timeout_seconds with Value omitted', {
      Resources: {
        LB: {
          Type: 'AWS::ElasticLoadBalancingV2::LoadBalancer',
          Properties: { Subnets: ['subnet-1', 'subnet-2'], LoadBalancerAttributes: [{ Key: 'idle_timeout.timeout_seconds' }] },
        },
      },
    }],
    ['pf-ec2-vpn-phase-lifetime-order', 'Phase2LifetimeSeconds set, Phase1LifetimeSeconds omitted', vpn({ Phase2LifetimeSeconds: 1800 })],
    ['pf-ec2-vpn-rekey-margin', 'RekeyMarginTimeSeconds set, Phase2LifetimeSeconds omitted', vpn({ RekeyMarginTimeSeconds: 540 })],
  ])('%s stays silent: %s', (ruleId, _case, tpl) => {
    expect(customIds(tpl)).not.toContain(ruleId);
  });
});

describe('s3 bucket rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  const bucket = (props: Record<string, unknown>) => ({
    Resources: { B: { Type: 'AWS::S3::Bucket', Properties: props } },
  });

  describe('pf-s3-replication-requires-versioning', () => {
    test('skips when Status is present but unresolvable (regression: fired before the input.resources fix)', () => {
      const t = {
        Parameters: { V: { Type: 'String' } },
        Resources: {
          B: {
            Type: 'AWS::S3::Bucket',
            Properties: {
              VersioningConfiguration: { Status: { Ref: 'V' } },
              ReplicationConfiguration: {
                Role: 'arn:aws:iam::123456789012:role/repl',
                Rules: [{ Status: 'Enabled', Destination: { Bucket: 'arn:aws:s3:::elsewhere' } }],
              },
            },
          },
        },
      };
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('still fires on a literal Suspended', () => {
      const t = bucket({
        VersioningConfiguration: { Status: 'Suspended' },
        ReplicationConfiguration: {
          Role: 'arn:aws:iam::123456789012:role/repl',
          Rules: [{ Status: 'Enabled', Destination: { Bucket: 'arn:aws:s3:::elsewhere' } }],
        },
      });
      expect(ids(diagnoseTemplate(t))).toContain('pf-s3-replication-requires-versioning');
    });
  });

  describe('pf-s3-replication-dest-versioning', () => {
    test('skips an external destination ARN — the target bucket is not in the template', () => {
      const t = {
        Resources: {
          Src: {
            Type: 'AWS::S3::Bucket',
            Properties: {
              VersioningConfiguration: { Status: 'Enabled' },
              ReplicationConfiguration: {
                Role: 'arn:aws:iam::123456789012:role/repl',
                Rules: [{ Status: 'Enabled', Destination: { Bucket: 'arn:aws:s3:::external-bucket' } }],
              },
            },
          },
        },
      };
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('fires when the in-template destination suspends versioning', () => {
      const t = {
        Resources: {
          Dest: { Type: 'AWS::S3::Bucket', Properties: { VersioningConfiguration: { Status: 'Suspended' } } },
          Src: {
            Type: 'AWS::S3::Bucket',
            Properties: {
              VersioningConfiguration: { Status: 'Enabled' },
              ReplicationConfiguration: {
                Role: 'arn:aws:iam::123456789012:role/repl',
                Rules: [{ Status: 'Enabled', Destination: { Bucket: { 'Fn::GetAtt': ['Dest', 'Arn'] } } }],
              },
            },
          },
        },
      };
      expect(ids(diagnoseTemplate(t))).toContain('pf-s3-replication-dest-versioning');
    });
  });

  describe('pf-s3-notification-overlapping-filters', () => {
    const notif = (configs: unknown[]) => bucket({ NotificationConfiguration: { QueueConfigurations: configs } });
    const q = 'arn:aws:sqs:ap-northeast-1:123456789012:q';

    test('a wildcard event overlaps its specific form', () => {
      const t = notif([
        { Event: 's3:ObjectCreated:*', Queue: q, Filter: { S3Key: { Rules: [{ Name: 'prefix', Value: 'a/' }] } } },
        { Event: 's3:ObjectCreated:Put', Queue: q, Filter: { S3Key: { Rules: [{ Name: 'prefix', Value: 'a/b/' }] } } },
      ]);
      expect(ids(diagnoseTemplate(t))).toContain('pf-s3-notification-overlapping-filters');
    });

    test('disjoint suffixes keep overlapping prefixes legal', () => {
      const t = notif([
        { Event: 's3:ObjectCreated:*', Queue: q, Filter: { S3Key: { Rules: [{ Name: 'prefix', Value: 'a/' }, { Name: 'suffix', Value: '.jpg' }] } } },
        { Event: 's3:ObjectCreated:*', Queue: q, Filter: { S3Key: { Rules: [{ Name: 'prefix', Value: 'a/b/' }, { Name: 'suffix', Value: '.png' }] } } },
      ]);
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('disjoint event families never overlap', () => {
      const t = notif([
        { Event: 's3:ObjectCreated:*', Queue: q },
        { Event: 's3:ObjectRemoved:*', Queue: q },
      ]);
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('an unfiltered entry overlaps a filtered one across config kinds', () => {
      const t = bucket({
        NotificationConfiguration: {
          QueueConfigurations: [{ Event: 's3:ObjectCreated:*', Queue: q }],
          TopicConfigurations: [{ Event: 's3:ObjectCreated:Put', Topic: 'arn:aws:sns:ap-northeast-1:123456789012:t', Filter: { S3Key: { Rules: [{ Name: 'prefix', Value: 'x/' }] } } }],
        },
      });
      expect(ids(diagnoseTemplate(t))).toContain('pf-s3-notification-overlapping-filters');
    });
  });

  describe('pf-s3-lifecycle-days-order', () => {
    test('IA transition below 30 days alone is NOT flagged — the absolute minimum is gone (bench s01)', () => {
      const t = bucket({
        LifecycleConfiguration: { Rules: [{ Status: 'Enabled', Transitions: [{ StorageClass: 'STANDARD_IA', TransitionInDays: 5 }] }] },
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-s3-objectlock-requires-versioning', () => {
    test('skips when ObjectLockEnabled is true — the bucket is created lock-enabled', () => {
      const t = bucket({
        ObjectLockEnabled: true,
        ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled', Rule: { DefaultRetention: { Mode: 'GOVERNANCE', Days: 1 } } },
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('skips when ObjectLockEnabled is unresolvable', () => {
      const t = {
        Parameters: { L: { Type: 'String' } },
        Resources: {
          B: {
            Type: 'AWS::S3::Bucket',
            Properties: {
              ObjectLockEnabled: { Ref: 'L' },
              ObjectLockConfiguration: { ObjectLockEnabled: 'Enabled', Rule: { DefaultRetention: { Mode: 'GOVERNANCE', Days: 1 } } },
            },
          },
        },
      };
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-s3-accelerate-dotted-name', () => {
    test('skips when BucketName is generated (absent)', () => {
      const t = bucket({ AccelerateConfiguration: { AccelerationStatus: 'Enabled' } });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-s3-bucket-policy-action-resource', () => {
    const pol = (statement: Record<string, unknown>) => ({
      Resources: {
        B: { Type: 'AWS::S3::Bucket', Properties: {} },
        P: { Type: 'AWS::S3::BucketPolicy', Properties: { Bucket: { Ref: 'B' }, PolicyDocument: { Version: '2012-10-17', Statement: [statement] } } },
      },
    });

    test('a mixed resource list with an object ARN is legal', () => {
      const t = pol({
        Effect: 'Allow',
        Principal: '*',
        Action: ['s3:GetObject', 's3:ListBucket'],
        Resource: ['arn:aws:s3:::my-bucket', 'arn:aws:s3:::my-bucket/*'],
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('fires on an action list whose object action has only literal bucket ARNs', () => {
      const t = pol({
        Effect: 'Allow',
        Principal: '*',
        Action: ['s3:PutObjectAcl'],
        Resource: ['arn:aws:s3:::my-bucket'],
      });
      expect(ids(diagnoseTemplate(t))).toContain('pf-s3-bucket-policy-action-resource');
    });

    test('an unresolvable resource entry mutes the statement', () => {
      const t = pol({
        Effect: 'Allow',
        Principal: '*',
        Action: 's3:GetObject',
        Resource: [{ 'Fn::GetAtt': ['B', 'Arn'] }, { 'Fn::Sub': '${B.Arn}/*' }],
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('bucket-level actions on bucket ARNs stay silent', () => {
      const t = pol({
        Effect: 'Allow',
        Principal: '*',
        Action: 's3:ListBucket',
        Resource: { 'Fn::GetAtt': ['B', 'Arn'] },
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });
});

describe('cloudwatch logs rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  describe('pf-logs-subscription-kinesis-role', () => {
    const sf = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
      Resources: {
        LG: { Type: 'AWS::Logs::LogGroup', Properties: {} },
        SF: { Type: 'AWS::Logs::SubscriptionFilter', Properties: { LogGroupName: { Ref: 'LG' }, FilterPattern: '', ...props } },
        ...extra,
      },
    });

    test('an in-template stream via GetAtt is a provable Kinesis destination', () => {
      const t = sf(
        { DestinationArn: { 'Fn::GetAtt': ['Stream', 'Arn'] } },
        { Stream: { Type: 'AWS::Kinesis::Stream', Properties: { ShardCount: 1 } } },
      );
      expect(ids(diagnoseTemplate(t, 'ap-northeast-1'))).toContain('pf-logs-subscription-kinesis-role');
    });

    test('a Lambda destination without RoleArn stays silent — only vendor kinesis was measured', () => {
      const t = sf({ DestinationArn: { 'Fn::Sub': 'arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:f' } });
      expect(ids(diagnoseTemplate(t, 'ap-northeast-1'))).toHaveLength(0);
    });

    test('an unresolvable RoleArn counts as present', () => {
      const t = {
        Parameters: { R: { Type: 'String' } },
        Resources: {
          LG: { Type: 'AWS::Logs::LogGroup', Properties: {} },
          SF: {
            Type: 'AWS::Logs::SubscriptionFilter',
            Properties: {
              LogGroupName: { Ref: 'LG' },
              FilterPattern: '',
              DestinationArn: { 'Fn::Sub': 'arn:aws:kinesis:${AWS::Region}:${AWS::AccountId}:stream/s' },
              RoleArn: { Ref: 'R' },
            },
          },
        },
      };
      expect(ids(diagnoseTemplate(t, 'ap-northeast-1'))).toHaveLength(0);
    });
  });

  describe('pf-logs-filter-pattern-bracket', () => {
    test('surrounding whitespace does not hide the unbalanced bracket', () => {
      const t = {
        Resources: {
          LG: { Type: 'AWS::Logs::LogGroup', Properties: {} },
          MF: {
            Type: 'AWS::Logs::MetricFilter',
            Properties: {
              LogGroupName: { Ref: 'LG' },
              FilterPattern: '  [ip, status  ',
              MetricTransformations: [{ MetricName: 'm', MetricNamespace: 'cdkpf', MetricValue: '1' }],
            },
          },
        },
      };
      expect(ids(diagnoseTemplate(t))).toContain('pf-logs-filter-pattern-bracket');
    });
  });
});

describe('eventbridge rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  const rule = (props: Record<string, unknown>, parameters?: Record<string, unknown>) => ({
    ...(parameters ? { Parameters: parameters } : {}),
    Resources: {
      Q: { Type: 'AWS::SQS::Queue', Properties: {} },
      R: { Type: 'AWS::Events::Rule', Properties: props },
    },
  });
  const QARN = { 'Fn::GetAtt': ['Q', 'Arn'] };

  describe('pf-events-pattern-scalar-value', () => {
    // Nested keys are in scope: events:PutRule rejects
    // {"detail": {"a": {"b": {"c": "plain"}}}} the same way (measured 2026-09-07).
    test('a nested scalar is reported', () => {
      const t = rule({ EventPattern: { detail: { state: 'x' } }, Targets: [{ Id: 't1', Arn: QARN }] });
      expect(ids(diagnoseTemplate(t))).toEqual(['pf-events-pattern-scalar-value']);
    });

    // A list-typed parameter in place of a matcher array is a marker object
    // whose "__dynamic" key holds a string; it is not a bare scalar (issue #237).
    test('an intrinsic in place of a matcher array is not a bare scalar', () => {
      const t = rule(
        { EventPattern: { source: { Ref: 'Sources' } }, Targets: [{ Id: 't1', Arn: QARN }] },
        { Sources: { Type: 'CommaDelimitedList' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('a matcher object legally carries scalars and stays silent', () => {
      const t = rule({
        EventPattern: { source: ['a'], detail: { x: [{ prefix: 'a' }, { numeric: ['>', 0, '<', 10] }] } },
        Targets: [{ Id: 't1', Arn: QARN }],
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    // events:CreateArchive runs the same event-pattern validator as PutRule and
    // rejects the scalar with the same message (measured 2026-09-07, us-east-1).
    const archive = (pattern: unknown) => ({
      Resources: {
        A: {
          Type: 'AWS::Events::Archive',
          Properties: {
            SourceArn: 'arn:aws:events:us-east-1:123456789012:event-bus/default',
            EventPattern: pattern,
          },
        },
      },
    });

    test('an archive pattern with a bare scalar is reported', () => {
      expect(ids(diagnoseTemplate(archive({ source: 'app.x' })))).toEqual(['pf-events-pattern-scalar-value']);
    });

    test('an archive pattern wrapped in an array stays silent', () => {
      expect(ids(diagnoseTemplate(archive({ source: ['app.x'] })))).toHaveLength(0);
    });
  });

  describe('pf-events-pattern-operator', () => {
    // An intrinsic the engine cannot resolve reaches the rules as a marker
    // object ({"__ref": ...}, {"__dynamic": ...}). CloudFormation turns it into
    // a string before events:PutRule sees the pattern, so it is never an
    // operator; the lib skips markers at every depth (issue #237).
    test('a Ref or GetAtt inside a matcher array is not an operator', () => {
      const t = rule({ EventPattern: { source: ['aws.sqs'], resources: [QARN, { Ref: 'Q' }] }, Targets: [{ Id: 't1', Arn: QARN }] });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('a Join or Sub over another resource is not an operator', () => {
      const t = rule({
        EventPattern: {
          source: ['aws.sqs'],
          resources: [
            { 'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':sqs:us-east-1:123456789012:', { 'Fn::GetAtt': ['Q', 'QueueName'] }]] },
            { 'Fn::Sub': 'arn:${AWS::Partition}:sqs:${AWS::Region}:${AWS::AccountId}:${Q.QueueName}' },
          ],
        },
        Targets: [{ Id: 't1', Arn: QARN }],
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    // A no-default parameter is a two-key marker ({"__dynamic", "__param_type"}).
    test('a parameter without a default is not an operator', () => {
      const t = rule(
        { EventPattern: { source: ['aws.glue'], detail: { databaseName: [{ Ref: 'Name' }] } }, Targets: [{ Id: 't1', Arn: QARN }] },
        { Name: { Type: 'String' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('anything-but may wrap a Ref', () => {
      const t = rule({ EventPattern: { source: ['aws.sqs'], resources: [{ 'anything-but': QARN }] }, Targets: [{ Id: 't1', Arn: QARN }] });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('a Ref inside a $or branch of an archive pattern is not an operator', () => {
      const t = {
        Resources: {
          Q: { Type: 'AWS::SQS::Queue', Properties: {} },
          A: {
            Type: 'AWS::Events::Archive',
            Properties: {
              SourceArn: 'arn:aws:events:us-east-1:123456789012:event-bus/default',
              EventPattern: { source: ['aws.sqs'], detail: { $or: [{ queue: [{ Ref: 'Q' }] }, { name: ['x'] }] } },
            },
          },
        },
      };
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('a typo beside a Ref is still reported, once', () => {
      const t = rule({ EventPattern: { source: ['aws.sqs'], resources: [{ Ref: 'Q' }, { startsWith: 'x' }] }, Targets: [{ Id: 't1', Arn: QARN }] });
      expect(ids(diagnoseTemplate(t))).toEqual(['pf-events-pattern-operator']);
    });
  });

  describe('pf-events-pattern-empty', () => {
    test('an empty pattern next to a ScheduleExpression is not the verified shape', () => {
      const t = rule({ EventPattern: {}, ScheduleExpression: 'rate(5 minutes)', Targets: [{ Id: 't1', Arn: QARN }] });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-events-input-transformer-placeholders', () => {
    test('predefined aws.events.* variables need no declaration even without InputPathsMap', () => {
      const t = rule({
        EventPattern: { source: ['aws.ec2'] },
        Targets: [{ Id: 't1', Arn: QARN, InputTransformer: { InputTemplate: '"rule <aws.events.rule-name>"' } }],
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('an unresolvable InputPathsMap mutes the rule', () => {
      const t = rule(
        {
          EventPattern: { source: ['aws.ec2'] },
          Targets: [{ Id: 't1', Arn: QARN, InputTransformer: { InputPathsMap: { Ref: 'M' }, InputTemplate: '"<x>"' } }],
        },
        { M: { Type: 'String' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  const sched = (expr: string) => ({
    Resources: {
      S: {
        Type: 'AWS::Scheduler::Schedule',
        Properties: {
          FlexibleTimeWindow: { Mode: 'OFF' },
          ScheduleExpression: expr,
          Target: { Arn: 'arn:aws:sqs:ap-northeast-1:123456789012:q', RoleArn: 'arn:aws:iam::123456789012:role/r' },
        },
      },
    },
  });

  describe('pf-scheduler-rate-positive', () => {
    // Measured 2026-09-07 against scheduler:CreateSchedule: padding inside the
    // parentheses is rejected ("Invalid Schedule Expression rate( 1 minute )"),
    // so this is a violation, not a tolerated spelling.
    test('extra spacing inside rate() is rejected by the service', () => {
      const t = sched('rate( 2 hours )');
      expect(ids(diagnoseTemplate(t))).toEqual(['pf-scheduler-schedule-expression']);
    });
  });

  describe('pf-scheduler-schedule-expression', () => {
    // Oracle: each expression was run through scheduler:CreateSchedule
    // (us-east-1, 2026-09-07) with an assumable role. `rejected` is what the
    // service refused with "Invalid Schedule Expression"; `accepted` is what
    // it created, including the spellings the docs imply are invalid.
    const rejected = [
      'rate(5 weeks)', 'rate(1 second)', 'rate(1 week)', 'rate(-1 minutes)', 'rate(1.5 minutes)', 'rate( 1 minute )',
      'cron(0 20 * *)', 'cron(0 20 * * ? * *)',
      'cron(0 20 * * * *)', 'cron(0 20 ? * ? *)', 'cron(0 20 5 * 2 *)',
      'cron(60 20 * * ? *)', 'cron(-1 20 * * ? *)', 'cron(0 24 * * ? *)',
      'cron(0 20 0 * ? *)', 'cron(0 20 32 * ? *)', 'cron(0 20 * 0 ? *)', 'cron(0 20 * 13 ? *)',
      'cron(0 20 ? * 0 *)', 'cron(0 20 ? * 8 *)', 'cron(0 20 ? * 3#0 *)', 'cron(0 20 ? * 3#6 *)',
      'at(2030-01-01)', 'at(2030-01-01 00:00:00)', 'at(2030-13-01T00:00:00)', 'at(2030-01-01T00:00:00.000)',
    ];
    const accepted = [
      'rate(1 minute)', 'rate(1 minutes)', 'rate(2 minute)', 'rate(1 hour)', 'rate(1 day)', 'rate(1minute)',
      'cron(0 20 * * ?)', 'cron(0 20 * * ? *)', 'cron(0 20 5 * ? *)', 'cron(0 20 ? * 2 *)',
      'cron(59 23 * * ? *)', 'cron(0 20 ? * SUN *)', 'cron(0 20 ? * 3#1 *)',
      'cron(0 20 L * ? *)', 'cron(0 20 ? * 3L *)', 'cron(0 20 1W * ? *)',
      'at(2030-01-01T00:00:00)', 'at(2030-01-01T00:00)',
      'AT(2030-01-01T00:00:00)', 'RATE(1 minute)', 'CRON(0 20 * * ? *)',
    ];
    test.each(rejected)('%s is reported', (expr) => {
      expect(ids(diagnoseTemplate(sched(expr)))).toContain('pf-scheduler-schedule-expression');
    });
    test.each(accepted)('%s stays silent', (expr) => {
      expect(ids(diagnoseTemplate(sched(expr)))).toHaveLength(0);
    });
    test('an unresolvable expression is skipped', () => {
      const t = sched('rate(5 weeks)');
      (t.Resources.S.Properties as Record<string, unknown>).ScheduleExpression = { Ref: 'P' };
      expect(ids(diagnoseTemplate({ ...t, Parameters: { P: { Type: 'String' } } }))).toHaveLength(0);
    });
  });
});

// InputPathsMap がなければ、EventBridge はプレースホルダーを検査しない（bench 2026-11-25 us-east-1）
describe('pf-events-input-transformer-placeholders needs InputPathsMap', () => {
  const rule = (it: unknown) => ({
    Resources: {
      R: {
        Type: 'AWS::Events::Rule',
        Properties: { EventPattern: { source: ['x'] }, Targets: [{ Id: 't1', Arn: 'arn:aws:sqs:us-east-1:123456789012:q', InputTransformer: it }] },
      },
    },
  });
  const fired = (tpl: unknown) => diagnoseTemplate(tpl).filter((d) => d.source === 'CUSTOM' && d.ruleId === 'pf-events-input-transformer-placeholders');
  test('a placeholder without InputPathsMap is left alone', () => {
    expect(fired(rule({ InputTemplate: '"got <detailType>"' }))).toHaveLength(0);
  });
  test('a placeholder missing from InputPathsMap still fires', () => {
    expect(fired(rule({ InputPathsMap: { other: '$.detail' }, InputTemplate: '"got <detailType>"' }))).toHaveLength(1);
  });
});

describe('cloudwatch alarm rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const alarm = (props: Record<string, unknown>, parameters?: Record<string, unknown>) => ({
    ...(parameters ? { Parameters: parameters } : {}),
    Resources: { A: { Type: 'AWS::CloudWatch::Alarm', Properties: { ComparisonOperator: 'GreaterThanThreshold', EvaluationPeriods: 1, ...props } } },
  });
  const ms = (n: string) => ({ Metric: { MetricName: n, Namespace: 'cdkpf' }, Period: 60, Stat: 'Average' });

  describe('pf-cloudwatch-metric-query-returndata', () => {
    test('an unresolvable ReturnData makes the count unknowable — rule skips', () => {
      const t = alarm(
        { Metrics: [{ Id: 'm1', MetricStat: ms('x') }, { Id: 'm2', MetricStat: ms('y'), ReturnData: { Ref: 'P' } }], Threshold: 1 },
        { P: { Type: 'String' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-cloudwatch-composite-alarm-rule-syntax', () => {
    test('AT_LEAST and parenthesized groups are valid starts', () => {
      const t = {
        Resources: {
          C: { Type: 'AWS::CloudWatch::CompositeAlarm', Properties: { AlarmRule: 'AT_LEAST(2, ALARM("a"), ALARM("b"), ALARM("c"))' } },
          D: { Type: 'AWS::CloudWatch::CompositeAlarm', Properties: { AlarmRule: '(ALARM("a") AND OK("b"))' } },
        },
      };
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-cloudwatch-alarm-threshold', () => {
    test('a range operator with ThresholdMetricId and no Threshold is the anomaly-detection happy path', () => {
      const t = alarm({
        ComparisonOperator: 'LessThanLowerOrGreaterThanUpperThreshold',
        ThresholdMetricId: 'ad1',
        Metrics: [
          { Id: 'ad1', Expression: 'ANOMALY_DETECTION_BAND(m1, 2)' },
          // An anomaly alarm returns data from BOTH queries (bench 2026-09-08).
          { Id: 'm1', MetricStat: ms('x'), ReturnData: true },
        ],
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-cloudwatch-alarm-period', () => {
    test('high-resolution values and multiples of 60 stay silent', () => {
      const ok = (p: number) => alarm({ MetricName: 'x', Namespace: 'cdkpf', Statistic: 'Average', Period: p, Threshold: 1 });
      expect(ids(diagnoseTemplate(ok(10)))).toHaveLength(0);
      expect(ids(diagnoseTemplate(ok(300)))).toHaveLength(0);
      expect(ids(diagnoseTemplate(ok(90)))).toContain('pf-cloudwatch-alarm-period');
    });
  });
});

describe('api gateway rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const rest = (extra: Record<string, unknown>) => ({
    Resources: { Api: { Type: 'AWS::ApiGateway::RestApi', Properties: { Name: 'p' } }, ...extra },
  });
  const v2 = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
    Resources: { Api: { Type: 'AWS::ApiGatewayV2::Api', Properties: { Name: 'p', ProtocolType: 'HTTP', ...props } }, ...extra },
  });

  describe('pf-apigw-integration-http-method', () => {
    test('MOCK integrations do not need IntegrationHttpMethod', () => {
      const t = rest({
        M: {
          Type: 'AWS::ApiGateway::Method',
          Properties: {
            RestApiId: { Ref: 'Api' },
            ResourceId: { 'Fn::GetAtt': ['Api', 'RootResourceId'] },
            HttpMethod: 'GET',
            AuthorizationType: 'NONE',
            Integration: { Type: 'MOCK' },
          },
        },
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-apigw-deployment-no-methods', () => {
    test('an OpenAPI Body can define methods invisibly — rule skips', () => {
      const t = {
        Resources: {
          Api: {
            Type: 'AWS::ApiGateway::RestApi',
            Properties: { Body: { openapi: '3.0.1', info: { title: 'p', version: '1' }, paths: {} } },
          },
          Dep: { Type: 'AWS::ApiGateway::Deployment', Properties: { RestApiId: { Ref: 'Api' } } },
        },
      };
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('an imported rest api id is outside the template — rule skips', () => {
      const t = {
        Resources: {
          Dep: { Type: 'AWS::ApiGateway::Deployment', Properties: { RestApiId: 'abc123' } },
        },
      };
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-apigw-stage-variable-value', () => {
    test('every documented symbol including space is legal', () => {
      const t = rest({
        M: {
          Type: 'AWS::ApiGateway::Method',
          Properties: {
            RestApiId: { Ref: 'Api' },
            ResourceId: { 'Fn::GetAtt': ['Api', 'RootResourceId'] },
            HttpMethod: 'GET',
            AuthorizationType: 'NONE',
            Integration: { Type: 'MOCK' },
          },
        },
        Dep: { Type: 'AWS::ApiGateway::Deployment', DependsOn: 'M', Properties: { RestApiId: { Ref: 'Api' } } },
        St: {
          Type: 'AWS::ApiGateway::Stage',
          Properties: {
            RestApiId: { Ref: 'Api' },
            DeploymentId: { Ref: 'Dep' },
            StageName: 'dev',
            Variables: { a: 'v1 v2-x.y_z:8/p?q=1&r=2,end' },
          },
        },
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-apigw-model-schema-type', () => {
    test('a schema without type, or with an array type, is out of scope', () => {
      const model = (schema: unknown) =>
        rest({
          Mo: {
            Type: 'AWS::ApiGateway::Model',
            Properties: { RestApiId: { Ref: 'Api' }, ContentType: 'application/json', Schema: schema },
          },
        });
      expect(ids(diagnoseTemplate(model({ properties: { id: { type: 'string' } } })))).toHaveLength(0);
      expect(ids(diagnoseTemplate(model({ type: ['object', 'null'] })))).toHaveLength(0);
      expect(ids(diagnoseTemplate(model({ type: 'String' })))).toContain('pf-apigw-model-schema-type');
    });
  });

  describe('pf-apigwv2-http-route-selection', () => {
    test('both deploy-verified spellings stay silent', () => {
      expect(ids(diagnoseTemplate(v2({ RouteSelectionExpression: '$request.method $request.path' })))).toHaveLength(0);
      expect(ids(diagnoseTemplate(v2({ RouteSelectionExpression: '${request.method} ${request.path}' })))).toHaveLength(0);
    });
  });

  describe('pf-apigwv2-http-route-key', () => {
    test('websocket route keys are free-form — protocol guard mutes the rule', () => {
      const t = {
        Resources: {
          Api: {
            Type: 'AWS::ApiGatewayV2::Api',
            Properties: { Name: 'p', ProtocolType: 'WEBSOCKET', RouteSelectionExpression: '$request.body.action' },
          },
          Rt: { Type: 'AWS::ApiGatewayV2::Route', Properties: { ApiId: { Ref: 'Api' }, RouteKey: 'sendmessage' } },
        },
      };
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('a path with spaces is unmeasured — rule stays silent', () => {
      const t = v2({}, {
        Rt: { Type: 'AWS::ApiGatewayV2::Route', Properties: { ApiId: { Ref: 'Api' }, RouteKey: 'GET /a b' } },
      });
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });

    test('TRACE is deploy-verified as rejected', () => {
      const t = v2({}, {
        Rt: { Type: 'AWS::ApiGatewayV2::Route', Properties: { ApiId: { Ref: 'Api' }, RouteKey: 'TRACE /items' } },
      });
      expect(ids(diagnoseTemplate(t))).toContain('pf-apigwv2-http-route-key');
    });
  });

  describe('pf-apigwv2-request-authorizer-payload-version', () => {
    test('websocket REQUEST authorizers must not set the property — guard mutes the rule', () => {
      const t = {
        Resources: {
          Api: {
            Type: 'AWS::ApiGatewayV2::Api',
            Properties: { Name: 'p', ProtocolType: 'WEBSOCKET', RouteSelectionExpression: '$request.body.action' },
          },
          Auth: {
            Type: 'AWS::ApiGatewayV2::Authorizer',
            Properties: {
              ApiId: { Ref: 'Api' },
              Name: 'auth',
              AuthorizerType: 'REQUEST',
              AuthorizerUri: 'arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:123456789012:function:f/invocations',
              IdentitySource: ['route.request.header.Authorization'],
            },
          },
        },
      };
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });
});

describe('cognito rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const pool = (props: Record<string, unknown>) => ({
    Resources: { UP: { Type: 'AWS::Cognito::UserPool', Properties: { UserPoolName: 'p', ...props } } },
  });
  const client = (props: Record<string, unknown>, parameters?: Record<string, unknown>) => ({
    ...(parameters ? { Parameters: parameters } : {}),
    Resources: {
      UP: { Type: 'AWS::Cognito::UserPool', Properties: { UserPoolName: 'p' } },
      C: { Type: 'AWS::Cognito::UserPoolClient', Properties: { UserPoolId: { Ref: 'UP' }, ClientName: 'c', ...props } },
    },
  });

  describe('pf-cognito-token-validity-range', () => {
    test('the deploy-verified unit defaults apply when TokenValidityUnits is omitted', () => {
      expect(ids(diagnoseTemplate(client({ AccessTokenValidity: 25 })))).toContain('pf-cognito-token-validity-range');
      expect(ids(diagnoseTemplate(client({ RefreshTokenValidity: 4000 })))).toContain('pf-cognito-token-validity-range');
      expect(ids(diagnoseTemplate(client({ AccessTokenValidity: 12 })))).toHaveLength(0);
    });

    test('an unresolvable unit makes the duration unknowable — rule skips', () => {
      const t = client(
        { TokenValidityUnits: { AccessToken: { Ref: 'U' } }, AccessTokenValidity: 25 },
        { U: { Type: 'String' } },
      );
      expect(ids(diagnoseTemplate(t))).toHaveLength(0);
    });
  });

  describe('pf-cognito-token-expiration-order', () => {
    test('cross-unit comparison normalizes to seconds', () => {
      const ok = client({
        TokenValidityUnits: { AccessToken: 'hours', RefreshToken: 'days' },
        AccessTokenValidity: 23,
        RefreshTokenValidity: 1,
      });
      expect(ids(diagnoseTemplate(ok))).toHaveLength(0);
      const bad = client({
        TokenValidityUnits: { AccessToken: 'minutes', RefreshToken: 'minutes' },
        AccessTokenValidity: 200,
        RefreshTokenValidity: 90,
      });
      expect(ids(diagnoseTemplate(bad))).toContain('pf-cognito-token-expiration-order');
    });
  });

  describe('pf-cognito-mfa-sms-config', () => {
    test('declared factors mute the rule (TOTP-only pools deploy, bench c05b)', () => {
      expect(ids(diagnoseTemplate(pool({ MfaConfiguration: 'ON', EnabledMfas: ['SOFTWARE_TOKEN_MFA'] })))).toHaveLength(0);
      expect(ids(diagnoseTemplate(pool({ MfaConfiguration: 'OFF' })))).toHaveLength(0);
      expect(ids(diagnoseTemplate(pool({ MfaConfiguration: 'OPTIONAL' })))).toContain('pf-cognito-mfa-sms-config');
    });
  });

  describe('pf-cognito-client-credentials-secret', () => {
    test('GenerateSecret omitted defaults to false — rule fires; unresolvable skips', () => {
      const flows = {
        AllowedOAuthFlowsUserPoolClient: true,
        AllowedOAuthFlows: ['client_credentials'],
        AllowedOAuthScopes: ['rs/read'],
      };
      expect(ids(diagnoseTemplate(client(flows)))).toContain('pf-cognito-client-credentials-secret');
      const unresolvable = client({ ...flows, GenerateSecret: { Ref: 'G' } }, { G: { Type: 'String' } });
      expect(ids(diagnoseTemplate(unresolvable))).not.toContain('pf-cognito-client-credentials-secret');
    });
  });
});

/**
 * issue #393: `_pf_coglib_at` は欠けたキーに番兵の文字列 "__pf_absent" を返すので、
 * `is_string` を通ってしまい、省略した AttributeDataType を型として比べて誤検知していた。
 * 同じ書き方の pf-cognito-log-delivery-event-source-duplicate（EventSource 省略）と
 * pf-cognito-role-mapping-rule-match-type（MatchType 省略）は、省略した構成が実際にデプロイで
 * 失敗する（bench 2026-11-25）ので、そのまま残している。
 */
describe('the cognito absence sentinel is not read as a value (#393)', () => {
  const customIds = (tpl: unknown) => diagnoseTemplate(tpl).filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  test('pf-cognito-schema-standard-attr-datatype stays silent on a standard attribute without AttributeDataType', () => {
    // cognito.UserPool の standardAttributes が合成する形（CDK は AttributeDataType を出さない）
    const tpl = {
      Resources: {
        Pool: {
          Type: 'AWS::Cognito::UserPool',
          Properties: {
            Schema: [
              { Name: 'email', Required: true, Mutable: true },
              { Name: 'given_name', Required: false, Mutable: true },
            ],
          },
        },
      },
    };
    expect(customIds(tpl)).not.toContain('pf-cognito-schema-standard-attr-datatype');
  });

  test('pf-cognito-schema-standard-attr-datatype still fires on a retyped standard attribute', () => {
    const tpl = {
      Resources: {
        Pool: { Type: 'AWS::Cognito::UserPool', Properties: { Schema: [{ Name: 'email', AttributeDataType: 'Number' }] } },
      },
    };
    expect(customIds(tpl)).toContain('pf-cognito-schema-standard-attr-datatype');
  });
});

describe('pf-cognito-domain-reserved-word', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const domain = (d: string) => ({
    Resources: {
      UP: { Type: 'AWS::Cognito::UserPool', Properties: { UserPoolName: 'p' } },
      Dom: { Type: 'AWS::Cognito::UserPoolDomain', Properties: { UserPoolId: { Ref: 'UP' }, Domain: d } },
    },
  });

  test('reserved words match per hyphen segment, not substring (bench c07e: -awsome- deploys)', () => {
    expect(ids(diagnoseTemplate(domain('my-awsome-app')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(domain('my-aws-app')))).toContain('pf-cognito-domain-reserved-word');
    expect(ids(diagnoseTemplate(domain('login-amazon')))).toContain('pf-cognito-domain-reserved-word');
  });
});

describe('lambda function and esm rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const fn = (props: Record<string, unknown>) => ({
    Resources: {
      F: {
        Type: 'AWS::Lambda::Function',
        Properties: {
          Role: 'arn:aws:iam::123456789012:role/r',
          Code: { ZipFile: 'def handler(e, c):\n    return 0\n' },
          Runtime: 'python3.12',
          Handler: 'index.handler',
          ...props,
        },
      },
    },
  });
  const esm = (props: Record<string, unknown>) => ({
    Resources: {
      M: {
        Type: 'AWS::Lambda::EventSourceMapping',
        Properties: { FunctionName: 'my-fn', ...props },
      },
    },
  });

  describe('dead letter config rules', () => {
    test('a region-less s3 arn violates both the region and service rules (bench dl01)', () => {
      const t = fn({ DeadLetterConfig: { TargetArn: 'arn:aws:s3:::my-bucket' } });
      const fired = ids(diagnoseTemplate(t, 'us-east-1'));
      expect(fired).toContain('pf-lambda-dlq-region');
      expect(fired).toContain('pf-lambda-dlq-service');
    });

    test('without a deploy region the region rule skips but the service rule still fires', () => {
      const t = fn({ DeadLetterConfig: { TargetArn: 'arn:aws:lambda:us-east-1:123456789012:function:x' } });
      const fired = ids(diagnoseTemplate(t));
      expect(fired).not.toContain('pf-lambda-dlq-region');
      expect(fired).toContain('pf-lambda-dlq-service');
    });
  });

  describe('pf-lambda-layer-cross-account-needs-permission', () => {
    const RULE = 'pf-lambda-layer-cross-account-needs-permission';
    const INSIGHTS = 'arn:aws:lambda:us-east-1:580247275435:layer:LambdaInsightsExtension:60';
    const ADOT = 'arn:aws:lambda:us-east-1:615299751070:layer:AWSOpenTelemetryDistroPython:16';
    const PARAMS = 'arn:aws:lambda:us-east-1:177933569100:layer:AWS-Parameters-and-Secrets-Lambda-Extension:18';
    const PRIVATE = 'arn:aws:lambda:us-east-1:444455556666:layer:l:1';
    const own = (t: unknown, region?: string) => diagnoseTemplate(t, region).filter((d) => d.ruleId === RULE);

    test('layers AWS publishes are shared with every account (issue #238)', () => {
      expect(own(fn({ Layers: [INSIGHTS, ADOT, PARAMS] }), 'us-east-1')).toHaveLength(0);
    });

    test('the deploy account owns its own layer, written literally or through the pseudo parameter', () => {
      expect(own(fn({ Layers: ['arn:aws:lambda:us-east-1:123456789012:layer:mine:1'] }), 'us-east-1')).toHaveLength(0);
      expect(own(fn({ Layers: [{ 'Fn::Sub': 'arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:layer:mine:1' }] }), 'us-east-1')).toHaveLength(0);
    });

    test('a region mapping that resolves to an AWS layer is silent (the region-agnostic CDK route)', () => {
      const t = { Mappings: { M: { 'us-east-1': { arn: INSIGHTS } } }, ...fn({ Layers: [{ 'Fn::FindInMap': ['M', { Ref: 'AWS::Region' }, 'arn'] }] }) };
      expect(own(t, 'us-east-1')).toHaveLength(0);
    });

    test('a private layer of another account is reported once, as a warning', () => {
      const ds = own(fn({ Layers: [INSIGHTS, PRIVATE] }), 'us-east-1');
      expect(ds).toHaveLength(1);
      expect(ds[0].severity).toBe('WARN');
      expect(ds[0].message).toContain('444455556666');
    });

    test('without a deploy account the rule skips', () => {
      expect(own(fn({ Layers: [PRIVATE] }))).toHaveLength(0);
    });
  });

  describe('event source mapping rules stay stream-agnostic', () => {
    const KINESIS = 'arn:aws:kinesis:us-east-1:123456789012:stream/s';
    test('kinesis sources take StartingPosition and big batches without a window', () => {
      const t1 = esm({ EventSourceArn: KINESIS, StartingPosition: 'LATEST' });
      const t2 = esm({ EventSourceArn: KINESIS, StartingPosition: 'LATEST', BatchSize: 100 });
      expect(ids(diagnoseTemplate(t1))).toHaveLength(0);
      expect(ids(diagnoseTemplate(t2))).toHaveLength(0);
    });

    test('a literal .fifo arn trips the fifo window rule', () => {
      const t = esm({
        EventSourceArn: 'arn:aws:sqs:us-east-1:123456789012:q.fifo',
        MaximumBatchingWindowInSeconds: 10,
      });
      expect(ids(diagnoseTemplate(t))).toContain('pf-lambda-esm-fifo-batching-window');
    });

    test('an explicit window of 0 still counts as no window', () => {
      const t = esm({
        EventSourceArn: 'arn:aws:sqs:us-east-1:123456789012:q',
        BatchSize: 100,
        MaximumBatchingWindowInSeconds: 0,
      });
      expect(ids(diagnoseTemplate(t))).toContain('pf-lambda-esm-batchsize-window');
    });
  });

  describe('code shape rules', () => {
    test('S3Key without S3Bucket is the other half of the pair', () => {
      const t = fn({});
      (t.Resources.F.Properties as Record<string, unknown>).Code = { S3Key: 'code.zip' };
      expect(ids(diagnoseTemplate(t))).toContain('pf-lambda-code-s3-pair');
    });

    test('ZipFile alongside ImageUri trips the exclusive rule', () => {
      const t = fn({});
      (t.Resources.F.Properties as Record<string, unknown>).Code = {
        ZipFile: 'def handler(e, c): pass',
        ImageUri: '123456789012.dkr.ecr.us-east-1.amazonaws.com/repo:tag',
      };
      expect(ids(diagnoseTemplate(t))).toContain('pf-lambda-code-zipfile-exclusive');
    });
  });
});

/**
 * pf-bedrock-flow-node-configuration: Configuration の中身が空の構造体になるノード型は、
 * Configuration なしでもデプロイできた（bench 2026-11-25 us-east-1: Input / Output / Iterator /
 * Collector がそれぞれ CREATE_COMPLETE で、Prepare も通った）。Prompt ノードは今までどおり要る。
 */
describe('pf-bedrock-flow-node-configuration skips node types with an empty configuration', () => {
  const RULE = 'pf-bedrock-flow-node-configuration';
  const flow = (nodes: unknown[]) => ({
    Resources: {
      F: {
        Type: 'AWS::Bedrock::Flow',
        Properties: { Name: 'f', ExecutionRoleArn: 'arn:aws:iam::123456789012:role/r', Definition: { Nodes: nodes } },
      },
    },
  });
  const fired = (tpl: unknown) => diagnoseTemplate(tpl).filter((d) => d.source === 'CUSTOM' && d.ruleId === RULE);

  test('Input, Output, Iterator and Collector nodes may omit Configuration', () => {
    expect(fired(flow([
      { Name: 'FlowInputNode', Type: 'Input', Outputs: [{ Name: 'document', Type: 'Array' }] },
      { Name: 'Iter', Type: 'Iterator', Inputs: [{ Name: 'array', Type: 'Array', Expression: '$.data' }] },
      { Name: 'Coll', Type: 'Collector', Inputs: [{ Name: 'arrayItem', Type: 'String', Expression: '$.data' }] },
      { Name: 'FlowOutputNode', Type: 'Output', Inputs: [{ Name: 'document', Type: 'Array', Expression: '$.data' }] },
    ]))).toHaveLength(0);
  });

  test('a Prompt node without Configuration still fires', () => {
    expect(fired(flow([
      { Name: 'Prompt1', Type: 'Prompt', Inputs: [{ Name: 'document', Type: 'String', Expression: '$.data' }] },
    ]))).toHaveLength(1);
  });
});

describe('firehose rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const stream = (props: Record<string, unknown>) => ({
    Resources: { DS: { Type: 'AWS::KinesisFirehose::DeliveryStream', Properties: props } },
  });
  const dest = {
    BucketARN: 'arn:aws:s3:::my-bucket',
    RoleARN: 'arn:aws:iam::123456789012:role/firehose-role',
  };

  test('the plain S3 destination variant also counts as the one destination', () => {
    expect(ids(diagnoseTemplate(stream({ S3DestinationConfiguration: dest })))).toHaveLength(0);
  });

  test('dynamic partitioning rules stay silent when the feature is off', () => {
    const t = stream({
      ExtendedS3DestinationConfiguration: {
        ...dest,
        DynamicPartitioningConfiguration: { Enabled: false },
        BufferingHints: { SizeInMBs: 5, IntervalInSeconds: 300 },
        Prefix: 'data/plain/',
      },
    });
    expect(ids(diagnoseTemplate(t))).toHaveLength(0);
  });

  test('DirectPut with a source configuration deploys (bench f06) — no rule fires', () => {
    const t = stream({
      DeliveryStreamType: 'DirectPut',
      KinesisStreamSourceConfiguration: {
        KinesisStreamARN: 'arn:aws:kinesis:us-east-1:123456789012:stream/s',
        RoleARN: 'arn:aws:iam::123456789012:role/firehose-role',
      },
      ExtendedS3DestinationConfiguration: dest,
    });
    expect(ids(diagnoseTemplate(t))).toHaveLength(0);
  });
});

describe('iam policy document rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const TRUST = {
    Version: '2012-10-17',
    Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }],
  };
  const inline = (stmt: unknown) => ({
    Resources: {
      R: {
        Type: 'AWS::IAM::Role',
        Properties: {
          AssumeRolePolicyDocument: TRUST,
          Policies: [{ PolicyName: 'p', PolicyDocument: { Version: '2012-10-17', Statement: stmt } }],
        },
      },
    },
  });

  test('intrinsic resources surface as marker objects and stay unjudged (measured)', () => {
    const t = {
      Resources: {
        B: { Type: 'AWS::S3::Bucket', Properties: {} },
        R: {
          Type: 'AWS::IAM::Role',
          Properties: {
            AssumeRolePolicyDocument: TRUST,
            Policies: [
              {
                PolicyName: 'p',
                PolicyDocument: {
                  Version: '2012-10-17',
                  Statement: [
                    { Effect: 'Allow', Action: 's3:GetObject', Resource: { 'Fn::GetAtt': ['B', 'Arn'] } },
                  ],
                },
              },
            ],
          },
        },
      },
    };
    expect(ids(diagnoseTemplate(t))).toHaveLength(0);
  });

  test('a single statement object (not array) is handled', () => {
    const t = inline({ Effect: 'Allow', Action: 'GetObject', Resource: '*' });
    expect(ids(diagnoseTemplate(t))).toContain('pf-iam-policy-action-format');
  });

  test('operator grammar accepts prefixes and IfExists, rejects the bare typo', () => {
    const cond = (c: unknown) => inline([{ Effect: 'Allow', Action: 's3:GetObject', Resource: '*', Condition: c }]);
    expect(ids(diagnoseTemplate(cond({ 'ForAllValues:StringEquals': { 'aws:TagKeys': ['a'] } })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(cond({ NumericLessThanEqualsIfExists: { 'aws:MultiFactorAuthAge': '300' } })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(cond({ StringEqual: { 'aws:username': 'x' } })))).toContain(
      'pf-iam-policy-condition-operator',
    );
  });

  test('wildcard action and NotResource-only statements are legal shapes', () => {
    expect(ids(diagnoseTemplate(inline([{ Effect: 'Allow', Action: '*', Resource: '*' }])))).toHaveLength(0);
    expect(
      ids(diagnoseTemplate(inline([{ Effect: 'Deny', Action: 's3:GetObject', NotResource: 'arn:aws:s3:::ok/*' }]))),
    ).toHaveLength(0);
  });
});

describe('ec2 and vpc rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const R = 'us-east-1';
  const vpc = (cidr: string) => ({ Resources: { V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: cidr } } } });
  const sgIn = (entry: Record<string, unknown>) => ({
    Resources: { G: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'x', VpcId: 'vpc-11112222', SecurityGroupIngress: [{ IpProtocol: 'tcp', FromPort: 80, ToPort: 80, ...entry }] } } },
  });
  const inst = (type: string, image: unknown) => ({
    Resources: { I: { Type: 'AWS::EC2::Instance', Properties: { InstanceType: type, ImageId: image } } },
  });
  const ARM_PATH = '{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64}}';
  const X86_PATH = '{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}';

  test('vpc cidr netmask: /16 and /28 legal, /8 and /29 flagged (bench e01/e01b)', () => {
    expect(ids(diagnoseTemplate(vpc('10.0.0.0/16')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(vpc('10.255.0.0/28')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(vpc('10.0.0.0/8')))).toContain('pf-ec2-vpc-cidr-block-size');
    expect(ids(diagnoseTemplate(vpc('10.0.0.0/29')))).toContain('pf-ec2-vpc-cidr-block-size');
  });

  test('sg rule sources: embedded zero-source is legal (bench e03) but standalone needs exactly one (e03c/e03e)', () => {
    expect(ids(diagnoseTemplate(sgIn({})))).toHaveLength(0);
    expect(ids(diagnoseTemplate(sgIn({ CidrIp: '10.1.0.0/24', CidrIpv6: '::/0' })))).toContain('pf-ec2-sg-source-exclusive');
    const standalone = (props: Record<string, unknown>) => ({
      Resources: { X: { Type: 'AWS::EC2::SecurityGroupIngress', Properties: { GroupId: 'sg-11112222', IpProtocol: 'tcp', FromPort: 80, ToPort: 80, ...props } } },
    });
    expect(ids(diagnoseTemplate(standalone({})))).toContain('pf-ec2-sg-source-exclusive');
    expect(ids(diagnoseTemplate(standalone({ CidrIp: '10.1.0.0/24' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(standalone({ CidrIp: '10.1.0.0/24', SourcePrefixListId: 'pl-11112222' })))).toContain('pf-ec2-sg-source-exclusive');
  });

  test('malformed CidrIp octet/prefix flagged; /32 boundary and intrinsic values silent (bench e14/e14b)', () => {
    expect(ids(diagnoseTemplate(sgIn({ CidrIp: '10.0.0.0/32' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(sgIn({ CidrIp: '10.0.999.0/24' })))).toContain('pf-ec2-sg-cidr-valid');
    expect(ids(diagnoseTemplate(sgIn({ CidrIp: '10.0.0.0/33' })))).toContain('pf-ec2-sg-cidr-valid');
    expect(ids(diagnoseTemplate(sgIn({ CidrIp: { 'Fn::ImportValue': 'net-cidr' } })))).toHaveLength(0);
  });

  test('route target count: a Ref-wired target is the one target; zero and two fire (bench e08/e08b)', () => {
    const route = (extra: Record<string, unknown>) => ({
      Resources: {
        G: { Type: 'AWS::EC2::InternetGateway' },
        X: { Type: 'AWS::EC2::Route', Properties: { RouteTableId: 'rtb-11112222', DestinationCidrBlock: '0.0.0.0/0', ...extra } },
      },
    });
    expect(ids(diagnoseTemplate(route({ GatewayId: { Ref: 'G' } })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(route({})))).toContain('pf-ec2-route-target-exactly-one');
    expect(ids(diagnoseTemplate(route({ GatewayId: { Ref: 'G' }, NatGatewayId: 'nat-0aaaabbbbccccdddd1' })))).toContain('pf-ec2-route-target-exactly-one');
  });

  test('nat gateway: explicit public without AllocationId fires; private without AllocationId is legal (bench e07/e07b)', () => {
    const nat = (props: Record<string, unknown>) => ({
      Resources: { N: { Type: 'AWS::EC2::NatGateway', Properties: { SubnetId: 'subnet-11112222', ...props } } },
    });
    expect(ids(diagnoseTemplate(nat({ ConnectivityType: 'public' })))).toContain('pf-ec2-natgw-allocation');
    expect(ids(diagnoseTemplate(nat({ ConnectivityType: 'private' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(nat({ ConnectivityType: 'private', AllocationId: 'eipalloc-11112222' })))).toContain('pf-ec2-natgw-allocation');
  });

  test('vpce service region: fires for both endpoint types, mutes on ServiceRegion, skips non-region segments (bench e09/e09c)', () => {
    const vpce = (props: Record<string, unknown>) => ({
      Resources: { P: { Type: 'AWS::EC2::VPCEndpoint', Properties: { VpcId: 'vpc-11112222', ...props } } },
    });
    expect(ids(diagnoseTemplate(vpce({ ServiceName: 'com.amazonaws.ap-northeast-1.s3' }), R))).toContain('pf-ec2-vpce-service-region');
    expect(ids(diagnoseTemplate(vpce({ ServiceName: 'com.amazonaws.ap-northeast-1.sqs', VpcEndpointType: 'Interface' }), R))).toContain('pf-ec2-vpce-service-region');
    expect(ids(diagnoseTemplate(vpce({ ServiceName: 'com.amazonaws.ap-northeast-1.sqs', VpcEndpointType: 'Interface', ServiceRegion: 'ap-northeast-1' }), R))).toHaveLength(0);
    expect(ids(diagnoseTemplate(vpce({ ServiceName: 'com.amazonaws.s3-global.accesspoint', VpcEndpointType: 'Interface' }), R))).toHaveLength(0);
    // gateway-service judgment is region-independent: fires even without deploy_region
    expect(ids(diagnoseTemplate(vpce({ ServiceName: 'com.amazonaws.ap-northeast-1.sqs' })))).toContain('pf-ec2-vpce-gateway-service');
    expect(ids(diagnoseTemplate(vpce({ ServiceName: 'com.amazonaws.ap-northeast-1.sqs' })))).not.toContain('pf-ec2-vpce-service-region');
  });

  test('instance arch heuristic: g4dn is x86, c7gn and a1 are arm, mac and literal AMIs are skipped (bench e12)', () => {
    expect(ids(diagnoseTemplate(inst('g4dn.xlarge', ARM_PATH)))).toContain('pf-ec2-instance-ami-arch');
    expect(ids(diagnoseTemplate(inst('c7gn.large', X86_PATH)))).toContain('pf-ec2-instance-ami-arch');
    expect(ids(diagnoseTemplate(inst('a1.large', X86_PATH)))).toContain('pf-ec2-instance-ami-arch');
    expect(ids(diagnoseTemplate(inst('t4g.micro', ARM_PATH)))).toHaveLength(0);
    expect(ids(diagnoseTemplate(inst('mac2.metal', ARM_PATH)))).toHaveLength(0);
    expect(ids(diagnoseTemplate(inst('t3.micro', 'ami-11112222333344445')))).toHaveLength(0);
  });

  test('placement group: spread strategy and literal (pre-existing) group names stay silent (bench e11 family)', () => {
    const pgTpl = (strategy: string | undefined, pg: unknown, type = 't3.micro') => ({
      Resources: {
        ...(strategy ? { P: { Type: 'AWS::EC2::PlacementGroup', Properties: { Strategy: strategy } } } : {}),
        I: { Type: 'AWS::EC2::Instance', Properties: { InstanceType: type, ImageId: X86_PATH, PlacementGroupName: pg } },
      },
    });
    expect(ids(diagnoseTemplate(pgTpl('cluster', { Ref: 'P' })))).toContain('pf-ec2-pg-cluster-burstable');
    expect(ids(diagnoseTemplate(pgTpl('spread', { Ref: 'P' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(pgTpl(undefined, 'my-existing-group')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(pgTpl('cluster', { Ref: 'P' }, 'c5.large')))).toHaveLength(0);
  });

  test('volume kms: explicit false fires like absence; unresolvable Encrypted stays silent (bench e06/e06b)', () => {
    const volT = (props: Record<string, unknown>) => ({
      Parameters: { Enc: { Type: 'String' } },
      Resources: { W: { Type: 'AWS::EC2::Volume', Properties: { AvailabilityZone: 'us-east-1a', VolumeType: 'gp3', Size: 10, KmsKeyId: 'alias/aws/ebs', ...props } } },
    });
    expect(ids(diagnoseTemplate(volT({ Encrypted: false })))).toContain('pf-ec2-volume-kms-encrypted');
    expect(ids(diagnoseTemplate(volT({ Encrypted: { Ref: 'Enc' } })))).toHaveLength(0);
  });
});

/**
 * pf-iam-policy-version: Version を省略したポリシーを "__pf_absent" という版として誤検知していた。
 * 2026-11-25 に us-east-1 で確かめた振る舞いを固定する。ロールのインラインポリシーと
 * AWS::IAM::Policy は省略（既定は 2008-10-17）も 2008-10-17 も受け付け、AWS::IAM::ManagedPolicy は
 * どちらも "Policy document must be version 2012-10-17 or greater." で拒否する。
 */
describe('pf-iam-policy-version follows the resource type', () => {
  const RULE = 'pf-iam-policy-version';
  const fired = (tpl: unknown) => diagnoseTemplate(tpl).filter((d) => d.source === 'CUSTOM' && d.ruleId === RULE);
  const doc = (version?: unknown) => ({
    ...(version === undefined ? {} : { Version: version }),
    Statement: [{ Effect: 'Allow', Action: 's3:ListAllMyBuckets', Resource: '*' }],
  });
  const trust = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] };
  const role = (version?: unknown) => ({
    Resources: { R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: trust, Policies: [{ PolicyName: 'p', PolicyDocument: doc(version) }] } } },
  });
  const policy = (version?: unknown) => ({
    Resources: {
      R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: trust } },
      P: { Type: 'AWS::IAM::Policy', Properties: { PolicyName: 'p', Roles: [{ Ref: 'R' }], PolicyDocument: doc(version) } },
    },
  });
  const managed = (version?: unknown) => ({
    Resources: { M: { Type: 'AWS::IAM::ManagedPolicy', Properties: { PolicyDocument: doc(version) } } },
  });

  test('inline and attached policies may omit Version or use 2008-10-17', () => {
    expect(fired(role())).toHaveLength(0);
    expect(fired(role('2008-10-17'))).toHaveLength(0);
    expect(fired(policy())).toHaveLength(0);
    expect(fired(policy('2008-10-17'))).toHaveLength(0);
  });

  test('an unknown Version still fires on inline and attached policies', () => {
    expect(fired(role('2012-10-18'))).toHaveLength(1);
    expect(fired(policy('2012-10-18'))).toHaveLength(1);
  });

  test('a managed policy needs 2012-10-17', () => {
    expect(fired(managed('2012-10-17'))).toHaveLength(0);
    const missing = fired(managed());
    expect(missing).toHaveLength(1);
    expect(missing[0].message).toContain('it is missing');
    expect(fired(managed('2008-10-17'))).toHaveLength(1);
    expect(fired(managed({ Ref: 'AWS::NoValue' }))).toHaveLength(0);
    // PolicyDocument そのものの欠落は、スキーマの必須チェックが扱う
    expect(fired({ Resources: { M: { Type: 'AWS::IAM::ManagedPolicy', Properties: {} } } })).toHaveLength(0);
  });
});

describe('rds and aurora rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const baseInst = {
    Engine: 'postgres',
    DBInstanceClass: 'db.t4g.micro',
    AllocatedStorage: '20',
    MasterUsername: 'benchuser',
    MasterUserPassword: 'benchpass123',
  };
  const inst = (p: Record<string, unknown>) => ({
    Resources: { I: { Type: 'AWS::RDS::DBInstance', DeletionPolicy: 'Delete', UpdateReplacePolicy: 'Delete', Properties: { ...baseInst, ...p } } },
  });

  test('backup window duration handles zero-padded times and midnight wrap (to_number leading-zero pitfall)', () => {
    expect(ids(diagnoseTemplate(inst({ PreferredBackupWindow: '03:00-03:29', BackupRetentionPeriod: 7 })))).toContain('pf-rds-backup-window-duration');
    expect(ids(diagnoseTemplate(inst({ PreferredBackupWindow: '03:00-03:30', BackupRetentionPeriod: 7 })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(inst({ PreferredBackupWindow: '23:50-00:20', BackupRetentionPeriod: 7 })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(inst({ PreferredBackupWindow: '23:50-00:10', BackupRetentionPeriod: 7 })))).toContain('pf-rds-backup-window-duration');
  });

  test('window overlap: same-day intersection fires, adjacent windows and other maintenance days stay silent', () => {
    const w = (b: string, m: string) => inst({ PreferredBackupWindow: b, PreferredMaintenanceWindow: m, BackupRetentionPeriod: 7 });
    expect(ids(diagnoseTemplate(w('03:00-04:00', 'mon:03:30-mon:04:30')))).toContain('pf-rds-window-overlap');
    expect(ids(diagnoseTemplate(w('03:00-04:00', 'mon:04:00-mon:05:00')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(w('03:00-04:00', 'Mon:03:30-Mon:04:30')))).toContain('pf-rds-window-overlap');
  });

  test('password rules ignore Secrets Manager dynamic references and non-literal values', () => {
    const secret = '{{resolve:secretsmanager:arn:aws:secretsmanager:us-east-1:123456789012:secret:x:SecretString:password}}';
    expect(ids(diagnoseTemplate(inst({ MasterUserPassword: secret })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(inst({ MasterUserPassword: 'has space x' })))).toContain('pf-rds-password-valid');
    expect(ids(diagnoseTemplate(inst({ MasterUserPassword: 'short' })))).toContain('pf-rds-password-valid');
  });

  test('gp3 threshold needs a custom setting; 400 GiB boundary and other engines stay silent', () => {
    expect(ids(diagnoseTemplate(inst({ StorageType: 'gp3', AllocatedStorage: '100' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(inst({ StorageType: 'gp3', AllocatedStorage: '100', StorageThroughput: 500 })))).toContain('pf-rds-gp3-iops-storage-threshold');
    expect(ids(diagnoseTemplate(inst({ Engine: 'sqlserver-ex', AllocatedStorage: '100', StorageType: 'gp3', Iops: 12000, MasterUsername: 'benchuser', MasterUserPassword: 'benchpass123' })))).toHaveLength(0);
  });

  test('io1 ratio is scoped to the benched postgres/io1 pair; ratio 50 exactly is legal', () => {
    expect(ids(diagnoseTemplate(inst({ StorageType: 'io1', AllocatedStorage: '100', Iops: 5000 })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(inst({ StorageType: 'io1', AllocatedStorage: '100', Iops: 5001 })))).toContain('pf-rds-io1-iops-ratio');
    expect(ids(diagnoseTemplate(inst({ Engine: 'mysql', StorageType: 'io1', AllocatedStorage: '100', Iops: 6000 })))).toHaveLength(0);
  });

  test('backtrack: zero disables cleanly on any engine; range check only on aurora-mysql', () => {
    const cl = (p: Record<string, unknown>) => ({
      Resources: { C: { Type: 'AWS::RDS::DBCluster', DeletionPolicy: 'Delete', UpdateReplacePolicy: 'Delete', Properties: { Engine: 'aurora-postgresql', MasterUsername: 'benchuser', MasterUserPassword: 'benchpass123', ...p } } },
    });
    expect(ids(diagnoseTemplate(cl({ BacktrackWindow: 0 })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(cl({ BacktrackWindow: 3600 })))).toContain('pf-rds-backtrack');
    expect(ids(diagnoseTemplate(cl({ Engine: 'aurora-mysql', BacktrackWindow: 259200 })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(cl({ Engine: 'aurora-mysql', BacktrackWindow: 259201 })))).toContain('pf-rds-backtrack');
  });

  test('dbname: only the letter-start half is claimed - underscores deploy clean (bench r15b)', () => {
    expect(ids(diagnoseTemplate(inst({ DBName: 'bench_db' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(inst({ DBName: '1abc' })))).toContain('pf-rds-dbname-format');
    expect(ids(diagnoseTemplate(inst({ Engine: 'mysql', DBName: '1abc' })))).toHaveLength(0);
  });
});

describe('batch rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const IMG = 'public.ecr.aws/amazonlinux/amazonlinux:latest';
  const fargateJd = (vcpu: unknown, mem: unknown) => ({
    Resources: {
      J: {
        Type: 'AWS::Batch::JobDefinition',
        Properties: {
          Type: 'container',
          PlatformCapabilities: ['FARGATE'],
          ContainerProperties: {
            Image: IMG,
            ExecutionRoleArn: 'arn:aws:iam::123456789012:role/exec',
            ResourceRequirements: [{ Type: 'VCPU', Value: vcpu }, { Type: 'MEMORY', Value: mem }],
          },
        },
      },
    },
  });
  const ceT = (cr: Record<string, unknown>, p: Record<string, unknown> = {}) => ({
    Resources: {
      C: {
        Type: 'AWS::Batch::ComputeEnvironment',
        Properties: {
          Type: 'MANAGED',
          ComputeResources: { Type: 'FARGATE', MaxvCpus: 4, Subnets: ['subnet-11112222'], SecurityGroupIds: ['sg-11112222'], ...cr },
          ...p,
        },
      },
    },
  });

  test('fargate combo: "1.0" normalizes onto tier 1; the 0.25 tier is a set (1536 is not min+step math)', () => {
    expect(ids(diagnoseTemplate(fargateJd('1.0', '2048')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(fargateJd('1.0', '1024')))).toContain('pf-batch-fargate-cpu-memory');
    expect(ids(diagnoseTemplate(fargateJd('0.25', '1536')))).toContain('pf-batch-fargate-cpu-memory');
    expect(ids(diagnoseTemplate(fargateJd('8', '20480')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(fargateJd('8', '17000')))).toContain('pf-batch-fargate-cpu-memory');
  });

  test('fargate combo: a VCPU written twice is the duplicate-type rule, not a runtime error that stops every Batch rule', () => {
    // emulator sweep 2026-12-10: two VCPU values made _pf_batchfcm_req produce multiple outputs.
    const t = fargateJd('0.25', '512');
    (t.Resources.J.Properties.ContainerProperties.ResourceRequirements as any[]).push({ Type: 'VCPU', Value: '512' });
    expect(ids(diagnoseTemplate(t))).toContain('pf-batch-jd-resource-requirements-duplicate-type');
  });

  test('fargate combo and exec-role rules stay silent for EC2-platform job definitions', () => {
    // A whole vCPU, because EC2 jobs carry their own floor (pf-batch-jd-resource-requirements-vcpu-min).
    const t = fargateJd('1', '2048');
    (t.Resources.J.Properties as any).PlatformCapabilities = ['EC2'];
    delete (t.Resources.J.Properties.ContainerProperties as any).ExecutionRoleArn;
    expect(ids(diagnoseTemplate(t))).toHaveLength(0);
  });

  test('fargate-only CE fields: EC2 compute environments may use AllocationStrategy', () => {
    expect(ids(diagnoseTemplate(ceT({ Type: 'EC2', AllocationStrategy: 'BEST_FIT', InstanceTypes: ['optimal'], InstanceRole: 'r' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(ceT({ Type: 'FARGATE_SPOT', InstanceTypes: ['optimal'] })))).toContain('pf-batch-fargate-ce-fields');
  });

  test('unmanaged rule is scoped to Fargate resource types; UNMANAGED + EC2 resources stay silent', () => {
    // An UNMANAGED environment has to carry its own ServiceRole, so the silent case spells one out.
    const svc = { Type: 'UNMANAGED', ServiceRole: 'arn:aws:iam::111122223333:role/AWSBatchServiceRole' };
    expect(ids(diagnoseTemplate(ceT({ Type: 'EC2', InstanceTypes: ['optimal'], InstanceRole: 'r' }, svc)))).toHaveLength(0);
    expect(ids(diagnoseTemplate(ceT({ Type: 'FARGATE_SPOT' }, { Type: 'UNMANAGED' })))).toContain('pf-batch-unmanaged-fargate');
  });

  // Branches the shipped fixtures cannot reach: each rule's fixture pair sits on one
  // of these cases, so the others are pinned here.
  test('compute environment branches the fixtures do not reach', () => {
    const eks = { EksConfiguration: { EksClusterArn: 'arn:aws:eks:us-east-1:111122223333:cluster/c', KubernetesNamespace: 'batch' } };
    const ec2 = { Type: 'EC2', InstanceTypes: ['optimal'], InstanceRole: 'r' };
    // ECS_* image types on an EKS environment (the fixture carries the EKS_* on ECS case).
    expect(ids(diagnoseTemplate(ceT({ ...ec2, MinvCpus: 0, AllocationStrategy: 'BEST_FIT_PROGRESSIVE', Ec2Configuration: [{ ImageType: 'ECS_AL2023' }] }, eks))))
      .toContain('pf-batch-ce-ec2-config-image-type');
    // BEST_FIT spelled out, not defaulted.
    expect(ids(diagnoseTemplate(ceT({ ...ec2, Type: 'SPOT', AllocationStrategy: 'BEST_FIT' })))).toContain('pf-batch-ce-spot-fleet-role');
    // InstanceTypes absent, not empty.
    expect(ids(diagnoseTemplate(ceT({ Type: 'EC2', InstanceRole: 'r' })))).toContain('pf-batch-ce-instance-types-required');
    // Security groups: Fargate has no launch template to fall back on; EC2 does.
    expect(ids(diagnoseTemplate(ceT({ Type: 'FARGATE', SecurityGroupIds: [] })))).toContain('pf-batch-ce-security-groups-required');
    expect(ids(diagnoseTemplate(ceT({ ...ec2, SecurityGroupIds: [], LaunchTemplate: { LaunchTemplateName: 'lt' } }))))
      .not.toContain('pf-batch-ce-security-groups-required');
    // The service-linked role by bare name, not by ARN path.
    expect(ids(diagnoseTemplate(ceT(ec2, { Type: 'UNMANAGED', ServiceRole: 'AWSServiceRoleForBatch' })))).toContain('pf-batch-ce-unmanaged-service-linked-role');
    // a1 is Graviton without a generation-plus-g family name.
    expect(ids(diagnoseTemplate(ceT({ ...ec2, InstanceTypes: ['a1.large', 'c5.large'] })))).toContain('pf-batch-ce-instance-types-architecture');
    expect(ids(diagnoseTemplate(ceT({ ...ec2, InstanceTypes: ['c6gd.large', 'im4gn.large'] })))).not.toContain('pf-batch-ce-instance-types-architecture');
  });

  test('queue order: absent list is schema territory and stays silent here; empty list fires', () => {
    const q = (props: Record<string, unknown>) => ({ Resources: { Q: { Type: 'AWS::Batch::JobQueue', Properties: { Priority: 1, ...props } } } });
    expect(ids(diagnoseTemplate(q({ ComputeEnvironmentOrder: [] })))).toContain('pf-batch-queue-order-required');
    expect(ids(diagnoseTemplate(q({ ComputeEnvironmentOrder: [{ Order: 1, ComputeEnvironment: 'arn:aws:batch:us-east-1:123456789012:compute-environment/x' }] })))).toHaveLength(0);
  });

  test('retry attempts: both edges fire; 1..10 stays silent', () => {
    const jdT = (attempts: number) => ({
      Resources: { J: { Type: 'AWS::Batch::JobDefinition', Properties: { Type: 'container', RetryStrategy: { Attempts: attempts }, ContainerProperties: { Image: IMG, ResourceRequirements: [{ Type: 'VCPU', Value: '1' }, { Type: 'MEMORY', Value: '2048' }] } } } },
    });
    expect(ids(diagnoseTemplate(jdT(11)))).toContain('pf-batch-retry-attempts');
    expect(ids(diagnoseTemplate(jdT(10)))).toHaveLength(0);
    expect(ids(diagnoseTemplate(jdT(1)))).toHaveLength(0);
    expect(ids(diagnoseTemplate(jdT(0)))).toContain('pf-batch-retry-attempts');
  });

  // 候補 3 本（文字種 / 長さ / ワイルドカード位置）をサービス側の 1 つのパターン検査に
  // まとめてあるので、フィクスチャ 1 枚では踏めない 2 分岐をここで押さえる。
  test('share identifier: charset, length and wildcard position are one pattern check', () => {
    const sp = (si: string) => ({
      Resources: { P: { Type: 'AWS::Batch::SchedulingPolicy', Properties: { FairsharePolicy: { ShareDistribution: [{ ShareIdentifier: si, WeightFactor: 1 }] } } } },
    });
    expect(ids(diagnoseTemplate(sp('*A')))).toContain('pf-batch-sp-share-identifier-pattern');
    expect(ids(diagnoseTemplate(sp('a'.repeat(256))))).toContain('pf-batch-sp-share-identifier-pattern');
    expect(ids(diagnoseTemplate(sp('UserA*')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(sp('team_A-1')))).toHaveLength(0);
  });

  test('weight factor: both edges fire; 0.0001..999.9999 stays silent', () => {
    const sp = (w: number) => ({
      Resources: { P: { Type: 'AWS::Batch::SchedulingPolicy', Properties: { FairsharePolicy: { ShareDistribution: [{ ShareIdentifier: 'teamA', WeightFactor: w }] } } } },
    });
    expect(ids(diagnoseTemplate(sp(0)))).toContain('pf-batch-sp-weight-factor-range');
    expect(ids(diagnoseTemplate(sp(1000)))).toContain('pf-batch-sp-weight-factor-range');
    expect(ids(diagnoseTemplate(sp(0.0001)))).toHaveLength(0);
    expect(ids(diagnoseTemplate(sp(999.9999)))).toHaveLength(0);
  });

  // 重複の鍵が State なのか Reason なのかは実測できていないので、両方そろった組だけを
  // 主張する。Reason 違いは沈黙する（サービスが受理する形を撃たない）。
  test('job state time limit actions: only a repeated state+reason pair fires', () => {
    const q = (actions: unknown[]) => ({
      Resources: { Q: { Type: 'AWS::Batch::JobQueue', Properties: { Priority: 1, ComputeEnvironmentOrder: [{ Order: 1, ComputeEnvironment: 'arn:aws:batch:us-east-1:123456789012:compute-environment/x' }], JobStateTimeLimitActions: actions } } },
    });
    const act = (reason: string) => ({ Action: 'CANCEL', MaxTimeSeconds: 600, Reason: reason, State: 'RUNNABLE' });
    const same = 'MISCONFIGURATION:COMPUTE_ENVIRONMENT_MAX_RESOURCE';
    expect(ids(diagnoseTemplate(q([act(same), act(same)])))).toContain('pf-batch-jq-jstla-duplicate');
    expect(ids(diagnoseTemplate(q([act(same), act('MISCONFIGURATION:JOB_RESOURCE_REQUIREMENT')])))).toHaveLength(0);
  });

  // TargetNodes は "n" / "n:" / ":m" / "n:m" の 4 形。開き端が NumNodes-1 まで伸びることを
  // 押さえないと、全ノードを覆う書き方がカバレッジ側の誤検知になる。
  test('node ranges: open-ended target nodes reach NumNodes-1', () => {
    const c = { Image: IMG, ResourceRequirements: [{ Type: 'VCPU', Value: '1' }, { Type: 'MEMORY', Value: '2048' }] };
    const mnp = (numNodes: number, targets: string[]) => ({
      Resources: { J: { Type: 'AWS::Batch::JobDefinition', Properties: { Type: 'multinode', NodeProperties: { MainNode: 0, NumNodes: numNodes, NodeRangeProperties: targets.map((t) => ({ TargetNodes: t, Container: c })) } } } },
    });
    expect(ids(diagnoseTemplate(mnp(4, ['0:'])))).toHaveLength(0);
    expect(ids(diagnoseTemplate(mnp(4, ['0', '1:'])))).toHaveLength(0);
    expect(ids(diagnoseTemplate(mnp(4, ['0:1'])))).toContain('pf-batch-jd-node-target-nodes-coverage');
    expect(ids(diagnoseTemplate(mnp(2, ['0:5'])))).toContain('pf-batch-jd-node-target-nodes-in-range');
  });

  // 候補 2 本（milliCPU と 0.25 刻みでない小数）をサービス側の 1 つの検査にまとめてある。
  test('eks cpu: milliCPU and non-quarter fractions fire, 0.25 steps stay silent', () => {
    const eks = (cpu: string) => ({
      Resources: { J: { Type: 'AWS::Batch::JobDefinition', Properties: { Type: 'container', EksProperties: { PodProperties: { Containers: [{ Name: 'main', Image: IMG, Resources: { Limits: { cpu, memory: '2048Mi' } } }] } } } } },
    });
    expect(ids(diagnoseTemplate(eks('100m')))).toContain('pf-batch-jd-eks-cpu-value');
    expect(ids(diagnoseTemplate(eks('0.3')))).toContain('pf-batch-jd-eks-cpu-value');
    expect(ids(diagnoseTemplate(eks('0.25')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(eks('2')))).toHaveLength(0);
  });

  // 予約プレフィックスの検査と名前パターンの検査は別物で、サービスも別の文で弾く。
  test('eks pod labels: reserved prefix and key name pattern are separate checks', () => {
    const lbl = (k: string) => ({
      Resources: { J: { Type: 'AWS::Batch::JobDefinition', Properties: { Type: 'container', EksProperties: { PodProperties: { Metadata: { Labels: { [k]: 'pf' } }, Containers: [{ Name: 'main', Image: IMG, Resources: { Limits: { cpu: '1', memory: '2048Mi' } } }] } } } } },
    });
    expect(ids(diagnoseTemplate(lbl('kubernetes.io/team')))).toEqual(['pf-batch-jd-eks-label-key-reserved-prefix']);
    expect(ids(diagnoseTemplate(lbl('-team')))).toEqual(['pf-batch-jd-eks-label-key-format']);
    expect(ids(diagnoseTemplate(lbl('team.example.com/name')))).toHaveLength(0);
  });
});

describe('elbv2 rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const VPC = 'vpc-11112222';
  const tgT = (p: Record<string, unknown>) => ({
    Resources: { T: { Type: 'AWS::ElasticLoadBalancingV2::TargetGroup', Properties: { Protocol: 'HTTP', Port: 80, VpcId: VPC, TargetType: 'instance', ...p } } },
  });

  test('stickiness pairs are scoped to the benched combinations', () => {
    const attrs = (type: string) => [{ Key: 'stickiness.enabled', Value: 'true' }, { Key: 'stickiness.type', Value: type }];
    expect(ids(diagnoseTemplate(tgT({ Protocol: 'TCP', TargetGroupAttributes: attrs('lb_cookie') })))).toContain('pf-elbv2-stickiness-type-protocol');
    expect(ids(diagnoseTemplate(tgT({ TargetGroupAttributes: attrs('source_ip') })))).toContain('pf-elbv2-stickiness-type-protocol');
    expect(ids(diagnoseTemplate(tgT({ TargetGroupAttributes: attrs('lb_cookie') })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(tgT({ Protocol: 'UDP', TargetGroupAttributes: attrs('lb_cookie') })))).toHaveLength(0);
  });

  test('tcp health check path: explicit HTTP health check protocol overrides a TCP target group', () => {
    expect(ids(diagnoseTemplate(tgT({ Protocol: 'TCP', HealthCheckProtocol: 'HTTP', HealthCheckPath: '/h' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(tgT({ Protocol: 'TCP', HealthCheckPath: '/h' })))).toContain('pf-elbv2-tcp-health-check-path');
    expect(ids(diagnoseTemplate(tgT({ HealthCheckPath: '/h' })))).toHaveLength(0);
  });

  test('listener protocol rule: NLB QUIC is legal per the service allow-set; literal LB ARNs stay silent', () => {
    const nlb = (proto: string, lbRef: unknown = { Ref: 'L' }, tgProto = 'TCP') => ({
      Resources: {
        L: { Type: 'AWS::ElasticLoadBalancingV2::LoadBalancer', Properties: { Type: 'network', Scheme: 'internal', Subnets: ['subnet-11112222', 'subnet-33334444'] } },
        T: { Type: 'AWS::ElasticLoadBalancingV2::TargetGroup', Properties: { Protocol: tgProto, Port: 80, VpcId: VPC, TargetType: 'instance' } },
        S: { Type: 'AWS::ElasticLoadBalancingV2::Listener', Properties: { LoadBalancerArn: lbRef, Protocol: proto, Port: 80, DefaultActions: [{ Type: 'forward', TargetGroupArn: { Ref: 'T' } }] } },
      },
    });
    expect(ids(diagnoseTemplate(nlb('QUIC')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(nlb('HTTP', { Ref: 'L' }, 'HTTP')))).toContain('pf-elbv2-listener-protocol-lb-type');
    expect(ids(diagnoseTemplate(nlb('HTTP', 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/x/1', 'HTTP')))).toHaveLength(0);
  });

  test('alb subnet count ignores NLBs and SubnetMappings-based load balancers', () => {
    const lb = (p: Record<string, unknown>) => ({ Resources: { L: { Type: 'AWS::ElasticLoadBalancingV2::LoadBalancer', Properties: { Scheme: 'internal', ...p } } } });
    expect(ids(diagnoseTemplate(lb({ Subnets: ['subnet-11112222'] })))).toContain('pf-elbv2-alb-subnet-count');
    expect(ids(diagnoseTemplate(lb({ Type: 'network', Subnets: ['subnet-11112222'] })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(lb({ SubnetMappings: [{ SubnetId: 'subnet-11112222' }] })))).toHaveLength(0);
  });

  test('rule priorities only clash on the same listener', () => {
    const two = (arn2: unknown) => ({
      Resources: {
        R1: { Type: 'AWS::ElasticLoadBalancingV2::ListenerRule', Properties: { ListenerArn: 'arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/x/1/a', Priority: 10, Conditions: [{ Field: 'path-pattern', PathPatternConfig: { Values: ['/a'] } }], Actions: [{ Type: 'forward', TargetGroupArn: 'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/t/50dc6c495c0c9188' }] } },
        R2: { Type: 'AWS::ElasticLoadBalancingV2::ListenerRule', Properties: { ListenerArn: arn2, Priority: 10, Conditions: [{ Field: 'path-pattern', PathPatternConfig: { Values: ['/a'] } }], Actions: [{ Type: 'forward', TargetGroupArn: 'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/t/50dc6c495c0c9188' }] } },
      },
    });
    expect(ids(diagnoseTemplate(two('arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/x/1/a')))).toContain('pf-elbv2-rule-priority-unique');
    expect(ids(diagnoseTemplate(two('arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/x/1/b')))).toHaveLength(0);
  });
});

describe('ecs service and cloudwatch dashboard rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const IMG = 'public.ecr.aws/amazonlinux/amazonlinux:2023';
  const svcT = (svcProps: Record<string, unknown>, tdProps?: Record<string, unknown>) => ({
    Resources: {
      Cluster: { Type: 'AWS::ECS::Cluster', Properties: {} },
      TaskDef: { Type: 'AWS::ECS::TaskDefinition', Properties: tdProps ?? { NetworkMode: 'bridge', ContainerDefinitions: [{ Name: 'app', Image: IMG, Essential: true, Memory: 512 }] } },
      Service: { Type: 'AWS::ECS::Service', Properties: { Cluster: { Ref: 'Cluster' }, TaskDefinition: { Ref: 'TaskDef' }, ...svcProps } },
    },
  });
  const dashT = (body: unknown, name?: string) => ({
    Resources: { Dash: { Type: 'AWS::CloudWatch::Dashboard', Properties: { DashboardBody: typeof body === 'string' ? body : JSON.stringify(body), ...(name ? { DashboardName: name } : {}) } } },
  });
  const widget = { type: 'text', x: 0, y: 0, width: 6, height: 6, properties: { markdown: 'hi' } };

  test('daemon rejects DesiredCount even at 0 (bench sv03b)', () => {
    expect(ids(diagnoseTemplate(svcT({ LaunchType: 'EC2', SchedulingStrategy: 'DAEMON', DesiredCount: 0 })))).toContain('pf-ecs-service-daemon-desired-count');
    expect(ids(diagnoseTemplate(svcT({ LaunchType: 'EC2', SchedulingStrategy: 'DAEMON' })))).toHaveLength(0);
  });

  test('network configuration vs task definition mode is cross-resource; external task definitions stay silent', () => {
    const netcfg = { AwsvpcConfiguration: { Subnets: ['subnet-11112222'] } };
    expect(ids(diagnoseTemplate(svcT({ LaunchType: 'EC2', DesiredCount: 0, NetworkConfiguration: netcfg })))).toContain('pf-ecs-service-network-config-mode');
    const ext = {
      Resources: {
        Service: { Type: 'AWS::ECS::Service', Properties: { TaskDefinition: 'arn:aws:ecs:us-east-1:123456789012:task-definition/td:1', LaunchType: 'EC2', DesiredCount: 0, NetworkConfiguration: netcfg } },
      },
    };
    expect(ids(diagnoseTemplate(ext))).toHaveLength(0);
  });

  test('deployment percent bounds fire on both sides', () => {
    expect(ids(diagnoseTemplate(svcT({ LaunchType: 'EC2', DesiredCount: 0, DeploymentConfiguration: { MinimumHealthyPercent: 101 } })))).toContain('pf-ecs-service-deployment-percent');
    expect(ids(diagnoseTemplate(svcT({ LaunchType: 'EC2', DesiredCount: 0, DeploymentConfiguration: { MaximumPercent: 90 } })))).toContain('pf-ecs-service-deployment-percent');
    // 100 / 100 は既存ルールの範囲チェックは通るが、CreateService は
    // "Both maximumPercent and minimumHealthyPercent cannot be 100 as this will block deployments"
    // で拒否する（bench 2026-09-08 us-east-1）。その帯を pf-ecs-svc-min-healthy-over-max-percent が拾う。
    const both100 = ids(diagnoseTemplate(svcT({ LaunchType: 'EC2', DesiredCount: 0, DeploymentConfiguration: { MinimumHealthyPercent: 100, MaximumPercent: 100 } })));
    expect(both100).not.toContain('pf-ecs-service-deployment-percent');
    expect(both100).toEqual(['pf-ecs-svc-min-healthy-over-max-percent']);
  });

  test('fargate placement fires for strategies too (bench sv09b)', () => {
    const strategies = [{ Type: 'spread', Field: 'attribute:ecs.availability-zone' }];
    const netcfg = { AwsvpcConfiguration: { Subnets: ['subnet-11112222'] } };
    const fargateTd = { RequiresCompatibilities: ['FARGATE'], NetworkMode: 'awsvpc', Cpu: '256', Memory: '512', ContainerDefinitions: [{ Name: 'app', Image: IMG, Essential: true }] };
    expect(ids(diagnoseTemplate(svcT({ LaunchType: 'FARGATE', DesiredCount: 0, NetworkConfiguration: netcfg, PlacementStrategies: strategies }, fargateTd)))).toContain('pf-ecs-service-fargate-placement');
    expect(ids(diagnoseTemplate(svcT({ LaunchType: 'EC2', DesiredCount: 0, PlacementStrategies: strategies })))).toHaveLength(0);
  });

  test('MetricStat.Period is covered by the alarm period rule (bench w11)', () => {
    const alarm = (period: number) => ({
      Resources: {
        Alarm: { Type: 'AWS::CloudWatch::Alarm', Properties: { ComparisonOperator: 'GreaterThanThreshold', EvaluationPeriods: 1, Threshold: 1, Metrics: [{ Id: 'm1', ReturnData: true, MetricStat: { Metric: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2' }, Period: period, Stat: 'Average' } }] } },
      },
    });
    expect(ids(diagnoseTemplate(alarm(45)))).toContain('pf-cloudwatch-alarm-period');
    expect(ids(diagnoseTemplate(alarm(300)))).toHaveLength(0);
  });

  test('dashboard widget checks stay inside the parsed body', () => {
    expect(ids(diagnoseTemplate(dashT({ widgets: [{ type: 'metric', x: 0, y: 0, width: 6, height: 6 }] })))).toContain('pf-cloudwatch-dashboard-widget-fields');
    expect(ids(diagnoseTemplate(dashT({ widgets: [{ ...widget, x: 24 }] })))).toContain('pf-cloudwatch-dashboard-widget-position');
    expect(ids(diagnoseTemplate(dashT({ widgets: [{ ...widget, type: 'metricc' }] })))).toHaveLength(0);
    const intrinsicBody = {
      Resources: { Dash: { Type: 'AWS::CloudWatch::Dashboard', Properties: { DashboardBody: { 'Fn::Sub': '{"widgets":${W}' } } } },
    };
    expect(ids(diagnoseTemplate(intrinsicBody))).toHaveLength(0);
  });

  test('shapes PutDashboard / PutInsightRule / PutAnomalyDetector / PutMetricStream accepted on 2026-12-17 stay silent', () => {
    const W = { type: 'metric', x: 0, y: 0, width: 6, height: 6 };
    const quiet = (t: unknown, id: string) => expect(ids(diagnoseTemplate(t))).not.toContain(id);
    // an alarm annotation alone (no region) and an insightRule widget with a region were accepted
    quiet(dashT({ widgets: [{ ...W, properties: { annotations: { alarms: ['arn:aws:cloudwatch:us-east-1:111111111111:alarm:x'] } } }] }), 'pf-cloudwatch-dashboard-metric-widget-source');
    quiet(dashT({ widgets: [{ ...W, properties: { region: 'us-east-1', insightRule: { maxContributorCount: 10, orderBy: 'Sum', ruleName: 'x' } } }] }), 'pf-cloudwatch-dashboard-metric-widget-source');
    // p99.999 was accepted by all four APIs and deployed as an alarm, a dashboard and a metric stream
    quiet(dashT({ widgets: [{ ...W, properties: { region: 'us-east-1', metrics: [['AWS/EC2', 'CPUUtilization']], stat: 'p99.999' } }] }), 'pf-cloudwatch-dashboard-widget-stat-syntax');
    // ...but the AnomalyDetector handler checks its own narrower pattern and rolled p99.999 back
    expect(ids(diagnoseTemplate({ Resources: { D: { Type: 'AWS::CloudWatch::AnomalyDetector', Properties: { SingleMetricAnomalyDetector: { Namespace: 'N', MetricName: 'm', Stat: 'p99.999' } } } } }))).toContain('pf-cloudwatch-anomaly-detector-stat-syntax');
    quiet({
      Resources: {
        S: {
          Type: 'AWS::CloudWatch::MetricStream',
          Properties: {
            FirehoseArn: 'arn:aws:firehose:us-east-1:111111111111:deliverystream/x',
            RoleArn: 'arn:aws:iam::111111111111:role/x',
            OutputFormat: 'json',
            StatisticsConfigurations: [{ IncludeMetrics: [{ Namespace: 'AWS/EC2', MetricName: 'CPUUtilization' }], AdditionalStatistics: ['p99.999'] }],
          },
        },
      },
    }, 'pf-cloudwatch-metric-stream-additional-statistic');
    quiet({
      Resources: {
        A: {
          Type: 'AWS::CloudWatch::Alarm',
          Properties: { ComparisonOperator: 'GreaterThanThreshold', EvaluationPeriods: 1, Threshold: 1, Metrics: [{ Id: 'm1', ReturnData: true, MetricStat: { Metric: { MetricName: 'm', Namespace: 'N' }, Period: 60, Stat: 'p99.999' } }] },
        },
      },
    }, 'pf-cloudwatch-metricstat-stat-syntax');
    // LogGroupARNs in place of LogGroupNames was accepted
    const body = { Schema: { Name: 'CloudWatchLogRule', Version: 1 }, LogGroupARNs: ['arn:aws:logs:us-east-1:111111111111:log-group:/pf/lg'], LogFormat: 'JSON', Contribution: { Keys: ['$.ip'], Filters: [] }, AggregateOn: 'Count' };
    quiet({ Resources: { R: { Type: 'AWS::CloudWatch::InsightRule', Properties: { RuleName: 'r1', RuleState: 'DISABLED', RuleBody: JSON.stringify(body) } } } }, 'pf-cloudwatch-insight-rule-body-unknown-key');
  });

  test('threshold metric id needs a ReturnData true match', () => {
    const alarm = (adReturnData: boolean) => ({
      Resources: {
        Alarm: { Type: 'AWS::CloudWatch::Alarm', Properties: { ComparisonOperator: 'LessThanLowerOrGreaterThanUpperThreshold', EvaluationPeriods: 1, ThresholdMetricId: 'ad1', Metrics: [{ Id: 'm1', ReturnData: true, MetricStat: { Metric: { MetricName: 'CPUUtilization', Namespace: 'AWS/EC2' }, Period: 300, Stat: 'Average' } }, { Id: 'ad1', ReturnData: adReturnData, Expression: 'ANOMALY_DETECTION_BAND(m1, 2)' }] } },
      },
    });
    expect(ids(diagnoseTemplate(alarm(false)))).toContain('pf-cloudwatch-threshold-metric-id');
    expect(ids(diagnoseTemplate(alarm(true)))).toHaveLength(0);
  });
});

/**
 * Step Functions ルールのうち、fail フィクスチャ 1 枚では踏めない分岐:
 * ネストしたスコープ（Parallel / Map）、L1 の Definition オブジェクト、
 * Activity、深さ 3 のネスト上限、リージョン束縛。
 */
/**
 * issue #394: サービスが拒否するのは Base が 0 より大きいエントリーが 2 つ以上ある戦略で、
 * meta.yaml#repro.expect の実測メッセージもそう言っている。`Base: 0` を数えてはいけない。
 */
describe('ECS capacity provider strategies count only Base > 0 (#394)', () => {
  const customIds = (tpl: unknown) => diagnoseTemplate(tpl).filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const svc = (strategy: unknown[]) => ({
    Resources: {
      Cluster: { Type: 'AWS::ECS::Cluster', Properties: {} },
      TD: {
        Type: 'AWS::ECS::TaskDefinition',
        Properties: {
          RequiresCompatibilities: ['FARGATE'],
          NetworkMode: 'awsvpc',
          Cpu: '256',
          Memory: '512',
          ContainerDefinitions: [{ Name: 'app', Image: 'public.ecr.aws/nginx/nginx:latest', Essential: true }],
        },
      },
      Svc: {
        Type: 'AWS::ECS::Service',
        Properties: {
          Cluster: { Ref: 'Cluster' },
          TaskDefinition: { Ref: 'TD' },
          DesiredCount: 0,
          NetworkConfiguration: { AwsvpcConfiguration: { Subnets: ['subnet-12345678'] } },
          CapacityProviderStrategy: strategy,
        },
      },
    },
  });

  test('stays silent when the second provider writes Base: 0', () => {
    const tpl = svc([
      { CapacityProvider: 'FARGATE_SPOT', Base: 2, Weight: 2 },
      { CapacityProvider: 'FARGATE', Base: 0, Weight: 1 },
    ]);
    expect(customIds(tpl)).not.toContain('pf-ecs-svc-capacity-provider-multiple-base');
  });

  test('still fires when two providers set Base above zero', () => {
    const tpl = svc([
      { CapacityProvider: 'FARGATE_SPOT', Base: 1, Weight: 2 },
      { CapacityProvider: 'FARGATE', Base: '1', Weight: 1 },
    ]);
    expect(customIds(tpl)).toContain('pf-ecs-svc-capacity-provider-multiple-base');
  });

  // CreateCluster の文言は "a base value defined" だが、Base: 0 は受け付けた（bench 2026-11-25）
  test('pf-ecs-cluster-default-strategy-multiple-base also counts only Base above zero', () => {
    const cluster = (strategy: unknown[]) => ({
      Resources: {
        Cluster: { Type: 'AWS::ECS::Cluster', Properties: { CapacityProviders: ['FARGATE', 'FARGATE_SPOT'], DefaultCapacityProviderStrategy: strategy } },
      },
    });
    expect(customIds(cluster([
      { CapacityProvider: 'FARGATE', Base: 1, Weight: 1 },
      { CapacityProvider: 'FARGATE_SPOT', Base: 0, Weight: 1 },
    ]))).not.toContain('pf-ecs-cluster-default-strategy-multiple-base');
    expect(customIds(cluster([
      { CapacityProvider: 'FARGATE', Base: 1, Weight: 1 },
      { CapacityProvider: 'FARGATE_SPOT', Base: 2, Weight: 1 },
    ]))).toContain('pf-ecs-cluster-default-strategy-multiple-base');
  });
});

describe('stepfunctions rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const pass = { Type: 'Pass', End: true };
  const L = 'arn:aws:lambda:us-east-1:123456789012:function:f';
  const role = { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'states.amazonaws.com' }, Action: 'sts:AssumeRole' }] } } };
  const machine = (states: Record<string, unknown>, props: Record<string, unknown> = {}, top: Record<string, unknown> = {}) => ({
    Resources: {
      Role: role,
      SM: {
        Type: 'AWS::StepFunctions::StateMachine',
        Properties: { RoleArn: { 'Fn::GetAtt': ['Role', 'Arn'] }, DefinitionString: JSON.stringify({ StartAt: Object.keys(states)[0], States: states, ...top }), ...props },
      },
    },
  });
  const branch = (states: Record<string, unknown>) => ({ StartAt: Object.keys(states)[0], States: states });

  test('missing-state sees Catch[].Next and nested scopes, and scopes names to the States block', () => {
    expect(ids(diagnoseTemplate(machine({ A: { Type: 'Task', Resource: L, End: true, Catch: [{ ErrorEquals: ['States.ALL'], Next: 'NOPE' }] } }))))
      .toContain('pf-sfn-asl-missing-state');
    expect(ids(diagnoseTemplate(machine({ P: { Type: 'Parallel', End: true, Branches: [branch({ X: { Type: 'Pass', Next: 'NOPE' } })] } }))))
      .toContain('pf-sfn-asl-missing-state');
    expect(ids(diagnoseTemplate(machine({ M: { Type: 'Map', End: true, ItemProcessor: branch({ X: { Type: 'Pass', Next: 'NOPE' } }) } }))))
      .toContain('pf-sfn-asl-missing-state');
    // a branch cannot transition to a top-level state
    const ds = diagnoseTemplate(machine({ P: { Type: 'Parallel', Next: 'Z', Branches: [branch({ X: { Type: 'Pass', Next: 'Z' } })] }, Z: pass }));
    expect(ids(ds)).toContain('pf-sfn-asl-missing-state');
    expect(ids(ds)).not.toContain('pf-sfn-asl-unreachable-state');
  });

  test('all ASL rules read the L1 Definition object too', () => {
    const tpl = machine({ A: pass });
    delete (tpl.Resources.SM.Properties as any).DefinitionString;
    (tpl.Resources.SM.Properties as any).Definition = { StartAt: 'A', States: { A: { Type: 'Pass', Next: 'NOPE', End: true }, Orphan: pass } };
    const got = ids(diagnoseTemplate(tpl));
    expect(got).toContain('pf-sfn-asl-missing-state');
    expect(got).toContain('pf-sfn-asl-next-end');
    expect(got).toContain('pf-sfn-asl-unreachable-state');
  });

  test('a definition wired through Fn::GetAtt to another resource is skipped, not misjudged', () => {
    const tpl = machine({ A: pass });
    (tpl.Resources.SM.Properties as any).DefinitionString = { 'Fn::Join': ['', ['{"StartAt":"A","States":{"A":{"Type":"Task","Resource":"', { 'Fn::GetAtt': ['Role', 'Arn'] }, '","Next":"NOPE"}}}']] };
    expect(ids(diagnoseTemplate(tpl))).toHaveLength(0);
  });

  test('duplicate state names are detected across nesting; unreachable ignores a dangling StartAt (E3601)', () => {
    expect(ids(diagnoseTemplate(machine({ A: { Type: 'Parallel', End: true, Branches: [branch({ A: pass })] } }))))
      .toContain('pf-sfn-asl-duplicate-state-name');
    const tpl = machine({ A: pass });
    (tpl.Resources.SM.Properties as any).DefinitionString = JSON.stringify({ StartAt: 'NOPE', States: { A: pass } });
    expect(ids(diagnoseTemplate(tpl))).toHaveLength(0);
  });

  test('nesting is inspected to depth 3 and silently ignored beyond', () => {
    const bad = { Type: 'Pass', Next: 'NOPE' };
    const wrap = (n: string, inner: Record<string, unknown>) => ({ [n]: { Type: 'Parallel', End: true, Branches: [branch(inner)] } });
    expect(ids(diagnoseTemplate(machine(wrap('P1', wrap('P2', wrap('P3', { X: bad }))))))).toContain('pf-sfn-asl-missing-state');
    expect(ids(diagnoseTemplate(machine(wrap('P1', wrap('P2', wrap('P3', wrap('P4', { X: bad })))))))).toHaveLength(0);
  });

  test('state-fields: known field on the wrong type and case variants fire; an unknown field is left alone', () => {
    expect(ids(diagnoseTemplate(machine({ C: { Type: 'Choice', Choices: [{ Variable: '$.x', IsPresent: true, Next: 'B' }], End: true }, B: pass }))))
      .toContain('pf-sfn-asl-state-fields');
    expect(ids(diagnoseTemplate(machine({ A: { Type: 'Pass', next: 'B', End: true }, B: pass }))))
      .toContain('pf-sfn-asl-state-fields');
    expect(ids(diagnoseTemplate(machine({ A: { Type: 'Pass', SomeFutureField: 1, End: true } }))))
      .not.toContain('pf-sfn-asl-state-fields');
  });

  test('query-language: JSONata top level with a JSONPath state, JSONPath state with Arguments, unclosed {% nested in Output', () => {
    expect(ids(diagnoseTemplate(machine({ A: { Type: 'Pass', QueryLanguage: 'JSONPath', End: true } }, {}, { QueryLanguage: 'JSONata' }))))
      .toContain('pf-sfn-asl-query-language');
    expect(ids(diagnoseTemplate(machine({ A: { Type: 'Task', Resource: L, Arguments: { x: 1 }, End: true } }))))
      .toContain('pf-sfn-asl-query-language');
    expect(ids(diagnoseTemplate(machine({ A: { Type: 'Pass', QueryLanguage: 'JSONata', Output: { a: { b: '{% $x' } }, End: true } }))))
      .toContain('pf-sfn-asl-query-language');
    expect(ids(diagnoseTemplate(machine({ A: { Type: 'Pass', Result: { a: '{% not jsonata' }, End: true } }))))
      .not.toContain('pf-sfn-asl-query-language');
  });

  test('integration-parameters: required fields, ".$" keys count as present, JSONata needs Arguments', () => {
    const task = (extra: Record<string, unknown>) => machine({ A: { Type: 'Task', Resource: 'arn:aws:states:::sqs:sendMessage', End: true, ...extra } });
    expect(ids(diagnoseTemplate(task({ Parameters: { QueueUrl: 'u' } })))).toContain('pf-sfn-asl-integration-parameters');
    expect(ids(diagnoseTemplate(task({ Parameters: { 'QueueUrl.$': '$.u', 'MessageBody': 'm' } })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(task({ QueryLanguage: 'JSONata' })))).toContain('pf-sfn-asl-integration-parameters');
    expect(ids(diagnoseTemplate(task({ QueryLanguage: 'JSONata', Arguments: { QueueUrl: 'u', MessageBody: 'm' } })))).toHaveLength(0);
  });

  test('resource-arn: .waitForTaskToken on Glue and .sync:2 outside states fire; supported patterns stay quiet', () => {
    const task = (res: string) => machine({ A: { Type: 'Task', Resource: res, Parameters: { JobName: 'j', StateMachineArn: 'a', TaskDefinition: 't' }, End: true } });
    expect(ids(diagnoseTemplate(task('arn:aws:states:::glue:startJobRun.waitForTaskToken')))).toContain('pf-sfn-asl-resource-arn');
    expect(ids(diagnoseTemplate(task('arn:aws:states:::ecs:runTask.sync:2')))).toContain('pf-sfn-asl-resource-arn');
    expect(ids(diagnoseTemplate(task('arn:aws:states:::glue:startJobRun.sync')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(task('arn:aws:states:::states:startExecution.sync:2')))).toHaveLength(0);
  });

  test('express-unsupported fires on an Activity inside a branch and on Distributed Map, only for EXPRESS', () => {
    const act = { Type: 'Task', Resource: 'arn:aws:states:us-east-1:123456789012:activity:Act', End: true };
    const states = { P: { Type: 'Parallel', End: true, Branches: [branch({ X: act })] } };
    expect(ids(diagnoseTemplate(machine(states, { StateMachineType: 'EXPRESS' })))).toContain('pf-sfn-express-unsupported');
    expect(ids(diagnoseTemplate(machine(states)))).toHaveLength(0);
    const dmap = { M: { Type: 'Map', End: true, ItemProcessor: { ProcessorConfig: { Mode: 'DISTRIBUTED', ExecutionType: 'STANDARD' }, ...branch({ X: pass }) } } };
    expect(ids(diagnoseTemplate(machine(dmap, { StateMachineType: 'EXPRESS' })))).toContain('pf-sfn-express-unsupported');
  });

  test('retry-catch: States.ALL not last, Catch without Next, bad JitterStrategy', () => {
    const task = (extra: Record<string, unknown>) => machine({ A: { Type: 'Task', Resource: L, Next: 'B', ...extra }, B: pass });
    expect(ids(diagnoseTemplate(task({ Retry: [{ ErrorEquals: ['States.ALL'] }, { ErrorEquals: ['X'] }] })))).toContain('pf-sfn-asl-retry-catch');
    expect(ids(diagnoseTemplate(task({ Catch: [{ ErrorEquals: ['States.ALL'] }] })))).toContain('pf-sfn-asl-retry-catch');
    expect(ids(diagnoseTemplate(task({ Retry: [{ ErrorEquals: ['X'], JitterStrategy: 'SOME' }] })))).toContain('pf-sfn-asl-retry-catch');
  });

  test('numeric-ranges: Retry MaxDelaySeconds over the cap and a string TimeoutSeconds; JSONata expressions pass', () => {
    const task = (extra: Record<string, unknown>) => machine({ A: { Type: 'Task', Resource: L, End: true, ...extra } });
    expect(ids(diagnoseTemplate(task({ Retry: [{ ErrorEquals: ['X'], MaxDelaySeconds: 31622401 }] })))).toContain('pf-sfn-asl-numeric-ranges');
    expect(ids(diagnoseTemplate(task({ TimeoutSeconds: '5' })))).toContain('pf-sfn-asl-numeric-ranges');
    expect(ids(diagnoseTemplate(task({ QueryLanguage: 'JSONata', TimeoutSeconds: '{% 5 %}' })))).toHaveLength(0);
  });

  test('name-charset and encryption-config cover AWS::StepFunctions::Activity; AWS_OWNED_KEY rejects KmsKeyId', () => {
    const activity = (props: Record<string, unknown>) => ({ Resources: { Act: { Type: 'AWS::StepFunctions::Activity', Properties: props } } });
    expect(ids(diagnoseTemplate(activity({ Name: 'my act' })))).toContain('pf-sfn-name-charset');
    expect(ids(diagnoseTemplate(activity({ Name: 'テスト' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(activity({ Name: 'a', EncryptionConfiguration: { Type: 'CUSTOMER_MANAGED_KMS_KEY' } })))).toContain('pf-sfn-encryption-config');
    expect(ids(diagnoseTemplate(activity({ Name: 'a', EncryptionConfiguration: { Type: 'AWS_OWNED_KEY', KmsKeyId: 'k' } })))).toContain('pf-sfn-encryption-config');
    expect(ids(diagnoseTemplate(activity({ Name: 'a', EncryptionConfiguration: { Type: 'AWS_OWNED_KEY' } })))).toHaveLength(0);
  });

  test('logging: two destinations and a non-:* literal ARN fire; Level OFF with destinations is fine', () => {
    const lg = (arn: unknown) => ({ CloudWatchLogsLogGroup: { LogGroupArn: arn } });
    const ok = 'arn:aws:logs:us-east-1:123456789012:log-group:/aws/vendedlogs/states/x:*';
    expect(ids(diagnoseTemplate(machine({ A: pass }, { LoggingConfiguration: { Level: 'ERROR', Destinations: [lg(ok), lg(ok)] } })))).toContain('pf-sfn-logging-destination');
    expect(ids(diagnoseTemplate(machine({ A: pass }, { LoggingConfiguration: { Level: 'ALL', Destinations: [lg('arn:aws:logs:us-east-1:123456789012:log-group:/x')] } })))).toContain('pf-sfn-logging-destination');
    expect(ids(diagnoseTemplate(machine({ A: pass }, { LoggingConfiguration: { Level: 'ALL', Destinations: [lg('arn:aws:s3:::bucket')] } })))).toContain('pf-sfn-logging-destination');
    expect(ids(diagnoseTemplate(machine({ A: pass }, { LoggingConfiguration: { Level: 'OFF', Destinations: [lg(ok), lg(ok)] } })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(machine({ A: pass }, { StateMachineName: 'テスト', LoggingConfiguration: { Level: 'ALL', Destinations: [lg(ok)] } })))).toContain('pf-sfn-logging-name-ascii');
    expect(ids(diagnoseTemplate(machine({ A: pass }, { StateMachineName: 'テスト' })))).toHaveLength(0);
  });

  test('kms-key-region fires only against the deploy region', () => {
    const t = (r: string) => machine({ A: pass }, { EncryptionConfiguration: { Type: 'CUSTOMER_MANAGED_KMS_KEY', KmsKeyId: `arn:aws:kms:${r}:123456789012:key/11111111-1111-1111-1111-111111111111` } });
    expect(ids(diagnoseTemplate(t('us-east-1'), 'ap-northeast-1'))).toContain('pf-sfn-kms-key-region');
    expect(ids(diagnoseTemplate(t('ap-northeast-1'), 'ap-northeast-1'))).toHaveLength(0);
    expect(ids(diagnoseTemplate(t('us-east-1')))).toHaveLength(0);
  });
});

/**
 * SQS / SNS ルールのうち、fail フィクスチャ 1 枚では踏めない分岐:
 * JSON 文字列形のポリシー、Topic 内インライン Subscription、リテラル ARN、
 * リージョン束縛、Ref / Fn::GetAtt の区別。
 */
/**
 * PipelineType を省略したパイプラインは、いまは V2 で作られる（bench 2026-11-25 us-east-1:
 * get-pipeline が pipelineType V2 / executionMode SUPERSEDED を返し、V2 専用の機能もそのまま
 * デプロイできた）。省略を V1 と読んでいた pf-codepipeline-v1-* の誤検知を固定する。
 */
describe('an omitted PipelineType is V2', () => {
  const RULES = ['action-provider', 'execution-mode', 'stage-conditions', 'triggers', 'variables'];
  const failTemplate = (r: string) => JSON.parse(fs.readFileSync(
    path.join(__dirname, '..', 'rules', 'codepipeline', `pf-codepipeline-v1-${r}`, 'templates', 'fail.template.json'), 'utf8'));
  const withoutType = (tpl: any) => {
    for (const res of Object.values<any>(tpl.Resources)) {
      if (res.Type === 'AWS::CodePipeline::Pipeline') delete res.Properties.PipelineType;
    }
    return tpl;
  };
  const ids = (tpl: unknown) => diagnoseTemplate(tpl).filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  test.each(RULES)('pf-codepipeline-v1-%s stays silent without PipelineType and fires on an explicit V1', (r) => {
    expect(ids(withoutType(failTemplate(r)))).not.toContain(`pf-codepipeline-v1-${r}`);
    expect(ids(failTemplate(r))).toContain(`pf-codepipeline-v1-${r}`);
  });
});

describe('sqs / sns rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const queue = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({ Resources: { Q: { Type: 'AWS::SQS::Queue', Properties: props }, ...extra } });
  const topic = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({ Resources: { T: { Type: 'AWS::SNS::Topic', Properties: props }, ...extra } });
  const sub = (props: Record<string, unknown>, topicProps: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) => ({
    Resources: { T: { Type: 'AWS::SNS::Topic', Properties: topicProps }, S: { Type: 'AWS::SNS::Subscription', Properties: { TopicArn: { Ref: 'T' }, ...props } }, ...extra },
  });
  const Q = { Q: { Type: 'AWS::SQS::Queue', Properties: {} } };
  const QARN = { 'Fn::GetAtt': ['Q', 'Arn'] };

  test('sqs policies are read both as objects and as JSON strings', () => {
    expect(ids(diagnoseTemplate(queue({ RedrivePolicy: JSON.stringify({ deadLetterTargetArn: 'arn:aws:sqs:us-east-1:123456789012:dlq', maxReceiveCount: 1001 }) }))))
      .toContain('pf-sqs-redrive-policy');
    expect(ids(diagnoseTemplate(queue({ RedriveAllowPolicy: JSON.stringify({ redrivePermission: 'allowAll', sourceQueueArns: ['arn:aws:sqs:us-east-1:123456789012:s'] }) }))))
      .toContain('pf-sqs-redrive-allow-policy');
    expect(ids(diagnoseTemplate(queue({ RedrivePolicy: { deadLetterTargetArn: 'arn:aws:sns:us-east-1:123456789012:t', maxReceiveCount: '5' } }))))
      .toContain('pf-sqs-redrive-policy');
  });

  test('sqs FIFO-only attributes: enum branch and the DeduplicationScope=queue pairing', () => {
    expect(ids(diagnoseTemplate(queue({ FifoQueue: true, DeduplicationScope: 'foo' })))).toContain('pf-sqs-fifo-only-attributes');
    expect(ids(diagnoseTemplate(queue({ FifoQueue: true, FifoThroughputLimit: 'perMessageGroupId', DeduplicationScope: 'queue' })))).toContain('pf-sqs-high-throughput-pairing');
    expect(ids(diagnoseTemplate(queue({ FifoQueue: true, FifoThroughputLimit: 'perQueue', DeduplicationScope: 'queue' })))).toHaveLength(0);
  });

  test('sqs DLQ type via literal ARN, and region binding for DLQ / redrive-allow sources', () => {
    expect(ids(diagnoseTemplate(queue({ FifoQueue: true, RedrivePolicy: { deadLetterTargetArn: 'arn:aws:sqs:us-east-1:123456789012:dlq', maxReceiveCount: 5 } }))))
      .toContain('pf-sqs-dlq-same-type');
    expect(ids(diagnoseTemplate(queue({ RedrivePolicy: { deadLetterTargetArn: 'arn:aws:sqs:us-east-1:123456789012:dlq', maxReceiveCount: 5 } }), 'ap-northeast-1')))
      .toContain('pf-sqs-redrive-arn-region');
    expect(ids(diagnoseTemplate(queue({ RedriveAllowPolicy: { redrivePermission: 'byQueue', sourceQueueArns: ['arn:aws:sqs:us-east-1:123456789012:s'] } }), 'ap-northeast-1')))
      .toContain('pf-sqs-redrive-arn-region');
    expect(ids(diagnoseTemplate(queue({ RedriveAllowPolicy: { redrivePermission: 'byQueue', sourceQueueArns: ['arn:aws:sqs:ap-northeast-1:123456789012:s'] } }), 'ap-northeast-1')))
      .toHaveLength(0);
  });

  test('QueuePolicy.Queues: a literal ARN fires, Ref and URLs do not', () => {
    const pol = (queues: unknown[]) => ({ Resources: { ...Q, P: { Type: 'AWS::SQS::QueuePolicy', Properties: { Queues: queues, PolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: 'sqs:SendMessage', Resource: '*' }] } } } } });
    expect(ids(diagnoseTemplate(pol(['arn:aws:sqs:us-east-1:123456789012:q'])))).toContain('pf-sqs-queue-policy-queues');
    expect(ids(diagnoseTemplate(pol([])))).toContain('pf-sqs-queue-policy-queues');
    expect(ids(diagnoseTemplate(pol([{ Ref: 'Q' }, 'https://sqs.us-east-1.amazonaws.com/123456789012/q'])))).toHaveLength(0);
  });

  test('sns inline Topic.Subscription entries are judged like standalone subscriptions', () => {
    expect(ids(diagnoseTemplate(topic({ Subscription: [{ Protocol: 'sqs', Endpoint: 'https://not-an-arn' }] })))).toContain('pf-sns-subscription-endpoint');
    expect(ids(diagnoseTemplate(topic({ FifoTopic: true, TopicName: 't.fifo', Subscription: [{ Protocol: 'lambda', Endpoint: 'arn:aws:lambda:us-east-1:123456789012:function:f' }] })))).toContain('pf-sns-fifo-topic-protocol');
    expect(ids(diagnoseTemplate(topic({ Subscription: [{ Protocol: 'email', Endpoint: 'a@example.com', RawMessageDelivery: true }] })))).toContain('pf-sns-raw-message-delivery');
  });

  test('sns endpoint shapes per protocol; resource references are skipped', () => {
    const t = (p: string, e: unknown) => sub({ Protocol: p, Endpoint: e }, {}, Q);
    expect(ids(diagnoseTemplate(t('lambda', 'arn:aws:sqs:us-east-1:123456789012:q')))).toContain('pf-sns-subscription-endpoint');
    expect(ids(diagnoseTemplate(t('email', 'nope')))).toContain('pf-sns-subscription-endpoint');
    expect(ids(diagnoseTemplate(t('https', 'http://example.com')))).toContain('pf-sns-subscription-endpoint');
    expect(ids(diagnoseTemplate(t('sms', 'hello')))).toContain('pf-sns-subscription-endpoint');
    expect(ids(diagnoseTemplate(t('foo', 'x')))).toContain('pf-sns-subscription-endpoint');
    expect(ids(diagnoseTemplate(t('sqs', QARN)))).toHaveLength(0);
    expect(ids(diagnoseTemplate(t('application', 'arn:aws:sns:us-east-1:123456789012:endpoint/GCM/app/1')))).toHaveLength(0);
  });

  test('sns FIFO topic / FIFO queue pairing through literal ARNs', () => {
    const lit = (topicArn: string, endpoint: string) => ({ Resources: { S: { Type: 'AWS::SNS::Subscription', Properties: { TopicArn: topicArn, Protocol: 'sqs', Endpoint: endpoint } } } });
    expect(ids(diagnoseTemplate(lit('arn:aws:sns:us-east-1:123456789012:t', 'arn:aws:sqs:us-east-1:123456789012:q.fifo')))).toContain('pf-sns-fifo-queue-on-standard-topic');
    expect(ids(diagnoseTemplate(lit('arn:aws:sns:us-east-1:123456789012:t.fifo', 'arn:aws:sqs:us-east-1:123456789012:q')))).toHaveLength(0);
    expect(ids(diagnoseTemplate({ Resources: { S: { Type: 'AWS::SNS::Subscription', Properties: { TopicArn: 'arn:aws:sns:us-east-1:123456789012:t.fifo', Protocol: 'email', Endpoint: 'a@example.com' } } } }))).toContain('pf-sns-fifo-topic-protocol');
  });

  test('sns filter policy shapes', () => {
    const fp = (policy: unknown, scope?: string) => sub({ Protocol: 'sqs', Endpoint: QARN, FilterPolicy: policy, ...(scope ? { FilterPolicyScope: scope } : {}) }, {}, Q);
    expect(ids(diagnoseTemplate(fp({ a: 'x' })))).toContain('pf-sns-filter-policy');
    expect(ids(diagnoseTemplate(fp({ a: [] })))).toContain('pf-sns-filter-policy');
    expect(ids(diagnoseTemplate(fp({ a: [['x']] })))).toContain('pf-sns-filter-policy');
    expect(ids(diagnoseTemplate(fp({ a: { b: ['x'] } })))).toContain('pf-sns-filter-policy');
    expect(ids(diagnoseTemplate(fp({ a: { b: ['x'] } }, 'MessageBody')))).toHaveLength(0);
    expect(ids(diagnoseTemplate(fp(JSON.stringify({ a: ['1'], b: ['1'], c: ['1'], d: ['1'], e: ['1'], f: ['1'] }))))).toContain('pf-sns-filter-policy');
    expect(ids(diagnoseTemplate(fp({ a: ['1'] }, 'Foo')))).toContain('pf-sns-filter-policy');
  });

  test('sns delivery policy: phase total, min>max, backoff enum, topic-level http policy', () => {
    const dp = (policy: unknown) => sub({ Protocol: 'https', Endpoint: 'https://example.com/h', DeliveryPolicy: policy });
    expect(ids(diagnoseTemplate(dp({ healthyRetryPolicy: { minDelayTarget: 30, maxDelayTarget: 20, numRetries: 3 } })))).toContain('pf-sns-delivery-policy');
    expect(ids(diagnoseTemplate(dp({ healthyRetryPolicy: { minDelayTarget: 1, maxDelayTarget: 20, numRetries: 3, numNoDelayRetries: 4 } })))).toContain('pf-sns-delivery-policy');
    expect(ids(diagnoseTemplate(dp({ healthyRetryPolicy: { minDelayTarget: 1, maxDelayTarget: 20, numRetries: 3, backoffFunction: 'foo' } })))).toContain('pf-sns-delivery-policy');
    expect(ids(diagnoseTemplate(dp({ throttlePolicy: { maxReceivesPerSecond: 0 } })))).toContain('pf-sns-delivery-policy');
    expect(ids(diagnoseTemplate(topic({ DeliveryPolicy: { http: { defaultHealthyRetryPolicy: { minDelayTarget: 30, maxDelayTarget: 20, numRetries: 3 } } } })))).toContain('pf-sns-delivery-policy');
  });

  test('sns subscription redrive and region are bound to the deploy region', () => {
    const rd = (arn: string) => sub({ Protocol: 'sqs', Endpoint: QARN, RedrivePolicy: { deadLetterTargetArn: arn } }, {}, Q);
    expect(ids(diagnoseTemplate(rd('arn:aws:sqs:us-east-1:123456789012:dlq'), 'ap-northeast-1'))).toContain('pf-sns-subscription-redrive');
    expect(ids(diagnoseTemplate(rd('arn:aws:sqs:ap-northeast-1:123456789012:dlq'), 'ap-northeast-1'))).toHaveLength(0);
    expect(ids(diagnoseTemplate(sub({ Protocol: 'sqs', Endpoint: QARN, RedrivePolicy: {} }, {}, Q)))).toContain('pf-sns-subscription-redrive');
    expect(ids(diagnoseTemplate(sub({ Protocol: 'sqs', Endpoint: QARN, Region: 'us-east-1' }, {}, Q), 'ap-northeast-1'))).toContain('pf-sns-subscription-region');
    expect(ids(diagnoseTemplate(sub({ Protocol: 'sqs', Endpoint: QARN, Region: 'ap-northeast-1' }, {}, Q), 'ap-northeast-1'))).toHaveLength(0);
    expect(ids(diagnoseTemplate({ Resources: { S: { Type: 'AWS::SNS::Subscription', Properties: { TopicArn: 'arn:aws:sns:us-east-1:123456789012:t', Protocol: 'https', Endpoint: 'https://example.com/h', Region: 'eu-west-1' } } } }))).toContain('pf-sns-subscription-region');
  });

  test('sns topic attribute values and TopicPolicy.Topics', () => {
    expect(ids(diagnoseTemplate(topic({ SignatureVersion: '0' })))).toContain('pf-sns-topic-attribute-values');
    expect(ids(diagnoseTemplate(topic({ TracingConfig: 'Foo' })))).toContain('pf-sns-topic-attribute-values');
    expect(ids(diagnoseTemplate(topic({ FifoTopic: true, TopicName: 't.fifo', ArchivePolicy: { MessageRetentionPeriod: 366 } })))).toContain('pf-sns-fifo-only-attributes');
    expect(ids(diagnoseTemplate(topic({}, { P: { Type: 'AWS::SNS::TopicPolicy', Properties: { Topics: ['my-topic'], PolicyDocument: {} } } })))).toContain('pf-sns-topic-policy-topics');
  });
});

/**
 * KMS / Secrets Manager / SSM ルールのうち、fail フィクスチャ 1 枚では踏めない分岐:
 * KeySpec×KeyUsage 表、キーポリシーの lockout 判定、リージョン・アカウント束縛、
 * GenerateSecretString の文字種計算、ローテーション式、SSM ドキュメント DSL、
 * Maintenance Window / Association の cron 受理集合。ハーネスは us-east-1 /
 * 123456789012 を deploy_region / deploy_account として注入する。
 */
/**
 * 実デプロイで別のエラー文が返ったケースで、メッセージがテンプレートの状態を正しく言うことを固定する
 * （bench 2026-11-25）。各ルールの pass テンプレートから 1 つプロパティを消して評価する。
 */
describe('messages match what the service answers for an omitted property', () => {
  const fixture = (rule: string) => {
    const dir = fs.readdirSync(path.join(__dirname, '..', 'rules')).find((svc) =>
      fs.existsSync(path.join(__dirname, '..', 'rules', svc, rule)))!;
    return JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'rules', dir, rule, 'templates', 'pass.template.json'), 'utf8'));
  };
  const drop = (tpl: any, type: string, keyPath: string) => {
    const keys = keyPath.split('.');
    for (const res of Object.values<any>(tpl.Resources)) {
      if (res.Type !== type) continue;
      let o = res.Properties;
      for (const key of keys.slice(0, -1)) o = o?.[key];
      if (o && keys[keys.length - 1] in o) { delete o[keys[keys.length - 1]]; return tpl; }
    }
    throw new Error(`${keyPath} not found`);
  };
  const LISTENER = 'AWS::ElasticLoadBalancingV2::Listener';
  const TG = 'AWS::ElasticLoadBalancingV2::TargetGroup';
  test.each([
    ['pf-elbv2-listener-sslpolicy-secure-only', 'pf-elbv2-listener-cert-exactly-one', LISTENER, 'Protocol', 'listener without Protocol'],
    ['pf-elbv2-listener-cert-insecure-protocol', 'pf-elbv2-listener-cert-exactly-one', LISTENER, 'Protocol', 'listener without Protocol'],
    ['pf-elbv2-listener-auth-action-https-only', 'pf-elbv2-action-oidc-endpoint-https', LISTENER, 'Protocol', 'listener without Protocol'],
    ['pf-elbv2-listener-alpn-tls-only', 'pf-elbv2-listener-alpn-single', LISTENER, 'Protocol', 'listener without Protocol'],
    ['pf-elbv2-listener-certificate-secure-listener', 'pf-elbv2-listener-certificate-secure-listener', LISTENER, 'Protocol', 'listener without Protocol'],
    ['pf-elbv2-listener-mtls-https-only', 'pf-elbv2-listener-mtls-ignore-expiry-verify-only', LISTENER, 'Protocol', 'listener without Protocol'],
    ['pf-elbv2-tg-attr-slow-start-scope', 'pf-elbv2-tg-slow-start-range', TG, 'Protocol', 'Protocol-less'],
    ['pf-opensearch-cognito-requires-ids', 'pf-opensearch-cognito-requires-ids', 'AWS::OpenSearchService::Domain', 'CognitoOptions.IdentityPoolId', 'IdentityPoolId needs to be specified'],
    ['pf-ssm-maintenance-window-task', 'pf-ssm-maintenance-window-task', 'AWS::SSM::MaintenanceWindowTask', 'MaxConcurrency', 'Max Concurrency must be a number greater than 0'],
    ['pf-agentcore-oauth2-provider-vendor-config', 'pf-agentcore-oauth2-provider-vendor-config', 'AWS::BedrockAgentCore::OAuth2CredentialProvider', 'Oauth2ProviderConfigInput.GoogleOauth2ProviderConfig', 'Exactly one credential provider config must be provided'],
    ['pf-batch-jd-resource-requirements-vcpu-min', 'pf-batch-jd-runtime-platform-cpu-arch-value', 'AWS::Batch::JobDefinition', 'PlatformCapabilities', 'for type VCPU in resourceRequirement is not valid'],
    ['pf-elbv2-tg-protocol-required-non-lambda', 'pf-elbv2-tg-protocol-required-non-lambda', TG, 'Port', 'A port must be specified'],
  ])('%s names the omission (from %s without %s.%s)', (rule, src, type, keyPath, expected) => {
    const ds = diagnoseTemplate(drop(fixture(src), type, keyPath)).filter((d) => d.source === 'CUSTOM' && d.ruleId === rule);
    expect(ds.length).toBeGreaterThan(0);
    expect(ds.map((d) => d.message).join(' | ')).toContain(expected);
    expect(ds.map((d) => d.message).join(' | ')).not.toContain('GENEVE listener');
  });
});

describe('kms / secretsmanager / ssm rules', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const key = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({ Resources: { Key: { Type: 'AWS::KMS::Key', Properties: props }, ...extra } });
  const ROOT = 'arn:aws:iam::123456789012:root';
  const stmt = (s: Record<string, unknown>) => ({ Version: '2012-10-17', Statement: [s] });
  const allow = (extra: Record<string, unknown>) => ({ Effect: 'Allow', Principal: { AWS: ROOT }, Action: 'kms:*', Resource: '*', ...extra });

  test('kms KeySpec x KeyUsage table and the KeyUsage requirement', () => {
    // RSA allows ENCRYPT_DECRYPT, so CreateKey defaults KeyUsage to it (bench 2026-12-06, #474)
    expect(ids(diagnoseTemplate(key({ KeySpec: 'RSA_2048' })))).not.toContain('pf-kms-key-spec-usage');
    expect(ids(diagnoseTemplate(key({ KeySpec: 'HMAC_256' })))).toContain('pf-kms-key-spec-usage');
    expect(ids(diagnoseTemplate(key({ KeyUsage: 'SIGN_VERIFY' })))).toContain('pf-kms-key-spec-usage');
    expect(ids(diagnoseTemplate(key({ KeySpec: 'ECC_NIST_P384', KeyUsage: 'KEY_AGREEMENT' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeySpec: 'ML_DSA_65', KeyUsage: 'ENCRYPT_DECRYPT' })))).toContain('pf-kms-key-spec-usage');
  });

  test('kms rotation on EXTERNAL material, SM2 region binding, unsupported origins', () => {
    expect(ids(diagnoseTemplate(key({ Origin: 'EXTERNAL', EnableKeyRotation: true })))).toContain('pf-kms-key-rotation');
    expect(ids(diagnoseTemplate(key({ EnableKeyRotation: true })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeySpec: 'SM2', KeyUsage: 'SIGN_VERIFY' }), 'ap-northeast-1'))).toContain('pf-kms-key-spec-region');
    expect(ids(diagnoseTemplate(key({ KeySpec: 'SM2', KeyUsage: 'SIGN_VERIFY' }), 'cn-north-1'))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeySpec: 'SM2', KeyUsage: 'SIGN_VERIFY' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ Origin: 'AWS_CLOUDHSM' })))).toContain('pf-kms-key-origin');
    // Origin is a case-sensitive enum (CloudFormation model validation, 2026-12-10)
    expect(ids(diagnoseTemplate(key({ Origin: 'aws_kms' })))).toContain('pf-kms-key-origin');
    expect(ids(diagnoseTemplate(key({ Origin: 'EXTERNAL' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate({ Parameters: { P: { Type: 'String' } }, ...key({ Origin: { Ref: 'P' } }) }))).toHaveLength(0);
  });

  test('kms key policy statement shape, in object and JSON-string form', () => {
    expect(ids(diagnoseTemplate(key({ KeyPolicy: { Version: '2012-10-17', Statement: [] } })))).toContain('pf-kms-key-policy-statement');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: { Version: '2012-10-17', Statement: [allow({}), { Effect: 'Allow', Principal: { AWS: ROOT }, Action: 'kms:Encrypt' }] } })))).toContain('pf-kms-key-policy-statement');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: JSON.stringify({ Version: '2012-10-17', Statement: [allow({}), { Effect: 'Allow', Principal: { AWS: ROOT }, Resource: '*' }] }) })))).toContain('pf-kms-key-policy-statement');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: { Version: '2012-10-17', Statement: [allow({}), allow({ Principal: { AWS: 'not-an-arn' }, Action: 'kms:Encrypt' })] } })))).toContain('pf-kms-key-policy-statement');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: { Version: '2012-10-17', Statement: [allow({ Principal: { AWS: [ROOT, '123456789012'] } })] } })))).toHaveLength(0);
    // Effect is required; condition operators are case-sensitive IAM names; a string policy must be JSON (CreateKey 2026-12-09)
    const noEffect: Record<string, unknown> = allow({ Action: 'kms:Encrypt' });
    delete noEffect.Effect;
    expect(ids(diagnoseTemplate(key({ KeyPolicy: { Version: '2012-10-17', Statement: [allow({}), noEffect] } })))).toContain('pf-kms-key-policy-statement');
    const cond = (op: string) => key({ KeyPolicy: { Version: '2012-10-17', Statement: [allow({ Condition: { [op]: { 'kms:CallerAccount': '123456789012' } } })] } });
    for (const op of ['stringequals', 'StringEqualz', 'NullIfExists', 'forallvalues:StringLike']) expect(ids(diagnoseTemplate(cond(op)))).toContain('pf-kms-key-policy-statement');
    for (const op of ['StringEquals', 'StringEqualsIgnoreCaseIfExists', 'ForAnyValue:StringLike', 'ForAllValues:ArnNotLike', 'Null', 'BoolIfExists', 'NotIpAddress', 'NumericGreaterThanEquals', 'DateLessThan', 'BinaryEquals']) {
      expect(ids(diagnoseTemplate(cond(op)))).toHaveLength(0);
    }
    const ifTpl = { Parameters: { P: { Type: 'String' } }, Conditions: { C: { 'Fn::Equals': [{ Ref: 'P' }, 'x'] } }, ...key({ KeyPolicy: { Version: '2012-10-17', Statement: [allow({ Condition: { 'Fn::If': ['C', { StringEquals: { a: 'b' } }, { Ref: 'AWS::NoValue' }] } })] } }) };
    expect(ids(diagnoseTemplate(ifTpl))).not.toContain('pf-kms-key-policy-statement');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: '{"Version":"2012-10-17","Statement":[' })))).toContain('pf-kms-key-policy-statement');
    // an assumed-role principal needs a session name of two or more characters (CreateKey InvalidArnException, 2026-12-10)
    const session = (p: unknown) => key({ KeyPolicy: { Version: '2012-10-17', Statement: [allow({}), allow({ Principal: { AWS: p }, Action: 'kms:Encrypt' })] } });
    for (const p of ['arn:aws:sts::123456789012:assumed-role/r/s', 'arn:aws:sts::123456789012:assumed-role/r', 'arn:aws:sts::123456789012:assumed-role/r/']) expect(ids(diagnoseTemplate(session(p)))).toContain('pf-kms-key-policy-statement');
    for (const p of ['arn:aws:sts::123456789012:assumed-role/r/ss', 'arn:aws:sts::123456789012:federated-user/bob']) expect(ids(diagnoseTemplate(session(p)))).toHaveLength(0);
  });

  test('kms key policy lockout: deny-only, service-only, foreign account, and the escapes', () => {
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Effect: 'Deny' })) })))).toContain('pf-kms-key-policy-lockout');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Principal: { Service: 'logs.amazonaws.com' } })) })))).toContain('pf-kms-key-policy-lockout');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Principal: { AWS: 'arn:aws:iam::999999999999:root' } })) }), 'us-east-1'))).toContain('pf-kms-key-policy-lockout');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Principal: { AWS: 'arn:aws:iam::999999999999:root' } })) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Action: 'kms:Put*' })) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Principal: '*', Action: ['kms:Encrypt', 'kms:PutKeyPolicy'] })) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Principal: { AWS: { 'Fn::GetAtt': ['Role', 'Arn'] } } })) }, { Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] } } } })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ BypassPolicyLockoutSafetyCheck: true, KeyPolicy: stmt(allow({ Effect: 'Deny' })) })))).toHaveLength(0);
    // the only grant names another key, or an unconditional Deny of kms:PutKeyPolicy covers the account (CreateKey 2026-12-09)
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Resource: 'arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111' })) })))).toContain('pf-kms-key-policy-lockout');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Resource: ['arn:aws:kms:us-east-1:123456789012:key/*'] })) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Resource: { 'Fn::Sub': 'arn:${AWS::Partition}:kms:${AWS::Region}:${AWS::AccountId}:key/x' } })) })))).toContain('pf-kms-key-policy-lockout');
    expect(ids(diagnoseTemplate({ Parameters: { P: { Type: 'String' } }, ...key({ KeyPolicy: stmt(allow({ Resource: { Ref: 'P' } })) }) }))).toHaveLength(0);
    const deny = (extra: Record<string, unknown>) => ({ Version: '2012-10-17', Statement: [allow({}), { Effect: 'Deny', Principal: { AWS: '*' }, Action: 'kms:PutKeyPolicy', Resource: '*', ...extra }] });
    expect(ids(diagnoseTemplate(key({ KeyPolicy: deny({}) })))).toContain('pf-kms-key-policy-lockout');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: deny({ Principal: '*', Action: 'kms:*' }) })))).toContain('pf-kms-key-policy-lockout');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: deny({ Principal: { AWS: { 'Fn::Sub': 'arn:${AWS::Partition}:iam::${AWS::AccountId}:root' } } }) }), 'us-east-1'))).toContain('pf-kms-key-policy-lockout');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: deny({ Principal: { AWS: ROOT } }) }), 'us-east-1'))).toContain('pf-kms-key-policy-lockout');
    expect(ids(diagnoseTemplate(key({ KeyPolicy: deny({ Principal: { AWS: ROOT } }) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeyPolicy: deny({ Condition: { Bool: { 'aws:MultiFactorAuthPresent': 'false' } } }) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeyPolicy: deny({ Principal: { AWS: 'arn:aws:iam::123456789012:role/r' } }) }), 'us-east-1'))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeyPolicy: deny({ Action: 'kms:Decrypt' }) })))).toHaveLength(0);
  });

  test('kms key policy charset: Latin-1 passes, other scripts fail, also in JSON-string form', () => {
    expect(ids(diagnoseTemplate(key({ KeyPolicy: stmt(allow({ Sid: 'Clé' })) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(key({ KeyPolicy: JSON.stringify(stmt(allow({ Sid: '鍵' }))) })))).toContain('pf-kms-key-policy-charset');
  });

  test('kms alias name and target', () => {
    const alias = (props: Record<string, unknown>) => key({}, { A: { Type: 'AWS::KMS::Alias', Properties: { TargetKeyId: { Ref: 'Key' }, ...props } } });
    expect(ids(diagnoseTemplate(alias({ AliasName: 'alias/AWS/x' })))).toContain('pf-kms-alias-name');
    expect(ids(diagnoseTemplate(alias({ AliasName: 'alias/x:y' })))).toContain('pf-kms-alias-name');
    expect(ids(diagnoseTemplate(alias({ AliasName: 'alias/x', TargetKeyId: 'alias/other' })))).toContain('pf-kms-alias-target');
    expect(ids(diagnoseTemplate(alias({ AliasName: 'alias/x', TargetKeyId: 'arn:aws:kms:us-east-1:999999999999:key/11111111-1111-1111-1111-111111111111' }), 'us-east-1'))).toContain('pf-kms-alias-target');
    expect(ids(diagnoseTemplate(alias({ AliasName: 'alias/x', TargetKeyId: 'arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111' }), 'us-east-1'))).toHaveLength(0);
    expect(ids(diagnoseTemplate(alias({ AliasName: 'alias/x' })))).toHaveLength(0);
  });

  test('kms replica primary ARN: same region, partition, mrk id, literal', () => {
    const rep = (arn: unknown) => ({ Resources: { R: { Type: 'AWS::KMS::ReplicaKey', Properties: { PrimaryKeyArn: arn, KeyPolicy: stmt(allow({})) } } } });
    expect(ids(diagnoseTemplate(rep('arn:aws:kms:us-east-1:123456789012:key/mrk-1234abcd12ab34cd56ef1234567890ab'), 'us-east-1'))).toContain('pf-kms-replica-primary-arn');
    expect(ids(diagnoseTemplate(rep('arn:aws:kms:us-west-2:123456789012:key/mrk-1234abcd12ab34cd56ef1234567890ab'), 'us-east-1'))).toHaveLength(0);
    expect(ids(diagnoseTemplate(rep('arn:aws:kms:us-west-2:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab')))).toContain('pf-kms-replica-primary-arn');
    expect(ids(diagnoseTemplate(rep('arn:aws-cn:kms:cn-north-1:123456789012:key/mrk-1234abcd12ab34cd56ef1234567890ab'), 'us-east-1'))).toContain('pf-kms-replica-primary-arn');
    expect(ids(diagnoseTemplate(rep('mrk-1234abcd12ab34cd56ef1234567890ab')))).toContain('pf-kms-replica-primary-arn');
  });

  const secret = (props: Record<string, unknown>, extra: Record<string, unknown> = {}, top: Record<string, unknown> = {}) => ({ ...top, Resources: { S: { Type: 'AWS::SecretsManager::Secret', Properties: props }, ...extra } });
  const TEMPLATE = { SecretStringTemplate: '{"username":"admin"}', GenerateStringKey: 'password' };

  test('secretsmanager GenerateSecretString: excluded types, lengths, template pairing', () => {
    expect(ids(diagnoseTemplate(secret({ GenerateSecretString: { ExcludeLowercase: true, ExcludeUppercase: true, ExcludeNumbers: true, ExcludePunctuation: true } })))).toContain('pf-secretsmanager-generate-secret-string');
    expect(ids(diagnoseTemplate(secret({ GenerateSecretString: { ExcludeCharacters: '0123456789' } })))).toContain('pf-secretsmanager-generate-secret-string');
    expect(ids(diagnoseTemplate(secret({ GenerateSecretString: { ExcludeCharacters: '0123456789', RequireEachIncludedType: false } })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(secret({ GenerateSecretString: { PasswordLength: 2, ExcludeNumbers: true, ExcludePunctuation: true } }))))
      .toHaveLength(0);
    expect(ids(diagnoseTemplate(secret({ GenerateSecretString: { PasswordLength: 0 } })))).toContain('pf-secretsmanager-generate-secret-string');
    expect(ids(diagnoseTemplate(secret({ GenerateSecretString: { SecretStringTemplate: '{"u":"x"}' } })))).toContain('pf-secretsmanager-generate-secret-string');
    expect(ids(diagnoseTemplate(secret({ GenerateSecretString: { SecretStringTemplate: '[1]', GenerateStringKey: 'password' } })))).toContain('pf-secretsmanager-generate-secret-string');
    expect(ids(diagnoseTemplate(secret({ GenerateSecretString: { PasswordLength: 16, ...TEMPLATE } })))).toHaveLength(0);
  });

  test('secretsmanager replica regions, KMS key binding, name charset', () => {
    expect(ids(diagnoseTemplate(secret({ ReplicaRegions: [{ Region: 'Tokyo' }] })))).toContain('pf-secretsmanager-replica-regions');
    expect(ids(diagnoseTemplate(secret({ ReplicaRegions: [{ Region: 'us-east-1' }] }), 'us-east-1'))).toContain('pf-secretsmanager-replica-regions');
    expect(ids(diagnoseTemplate(secret({ ReplicaRegions: [{ Region: 'us-west-2' }] }), 'us-east-1'))).toHaveLength(0);
    expect(ids(diagnoseTemplate(secret({ KmsKeyId: 'arn:aws:kms:eu-west-1:123456789012:key/11111111-1111-1111-1111-111111111111' }), 'us-east-1'))).toContain('pf-secretsmanager-kms-key');
    expect(ids(diagnoseTemplate(secret({ KmsKeyId: 'alias/aws/secretsmanager' }), 'us-east-1'))).toHaveLength(0);
    expect(ids(diagnoseTemplate(secret({ Name: '秘密' })))).toContain('pf-secretsmanager-secret-name');
  });

  const ROT: Record<string, unknown> = {
    Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] } } },
    Fn: { Type: 'AWS::Lambda::Function', Properties: { Runtime: 'python3.12', Handler: 'index.handler', Role: { 'Fn::GetAtt': ['Role', 'Arn'] }, Code: { ZipFile: 'def handler(e, c):\n    return None\n' } } },
    S: { Type: 'AWS::SecretsManager::Secret', Properties: { GenerateSecretString: TEMPLATE } },
    // RotateSecret needs Secrets Manager to be allowed to invoke the function (pf-secretsmanager-rotation-lambda-permission)
    Perm: { Type: 'AWS::Lambda::Permission', Properties: { FunctionName: { 'Fn::GetAtt': ['Fn', 'Arn'] }, Action: 'lambda:InvokeFunction', Principal: 'secretsmanager.amazonaws.com' } },
  };
  const LARN = { 'Fn::GetAtt': ['Fn', 'Arn'] };
  const TR = { Transform: 'AWS::SecretsManager-2024-09-16' };
  const rot = (props: Record<string, unknown>, top: Record<string, unknown> = {}) => ({ ...top, Resources: { ...ROT, R: { Type: 'AWS::SecretsManager::RotationSchedule', Properties: { SecretId: { Ref: 'S' }, ...props } } } });
  const rules = (rr: Record<string, unknown>) => rot({ RotationLambdaARN: LARN, RotationRules: rr });

  test('secretsmanager rotation rules: exclusivity, rate bounds, cron shape, duration', () => {
    expect(ids(diagnoseTemplate(rules({ AutomaticallyAfterDays: 30, ScheduleExpression: 'rate(10 days)' })))).toContain('pf-secretsmanager-rotation-rules');
    expect(ids(diagnoseTemplate(rules({ AutomaticallyAfterDays: 1001 })))).toContain('pf-secretsmanager-rotation-rules');
    for (const bad of ['rate(30 minutes)', 'rate(2 weeks)', 'rate(24 hours)', 'cron(15 8 * * ? *)', 'cron(0 8 * * ?)', 'cron(0 * * * ? *)', 'cron(0 */2 * * ? *)', 'cron(0 8,10 * * ? *)', 'cron(0 8 * * ? 2030)', 'cron(0 8 1 * 1 *)', 'every day']) {
      expect(ids(diagnoseTemplate(rules({ ScheduleExpression: bad })))).toContain('pf-secretsmanager-rotation-rules');
    }
    for (const ok of ['rate(4 hours)', 'rate(1000 days)', 'cron(0 0/4 * * ? *)', 'cron(0 8 ? * SAT *)', 'cron(0 8,16 * * ? *)']) {
      expect(ids(diagnoseTemplate(rules({ ScheduleExpression: ok })))).toHaveLength(0);
    }
    expect(ids(diagnoseTemplate(rules({ ScheduleExpression: 'rate(4 hours)', Duration: '5h' })))).toContain('pf-secretsmanager-rotation-rules');
    expect(ids(diagnoseTemplate(rules({ ScheduleExpression: 'rate(10 days)', Duration: '25h' })))).toContain('pf-secretsmanager-rotation-rules');
    expect(ids(diagnoseTemplate(rules({ ScheduleExpression: 'rate(4 hours)', Duration: '2' })))).toContain('pf-secretsmanager-rotation-rules');
    expect(ids(diagnoseTemplate(rules({ ScheduleExpression: 'cron(0 20 * * ? *)', Duration: '5h' })))).toContain('pf-secretsmanager-rotation-rules');
    expect(ids(diagnoseTemplate(rules({ ScheduleExpression: 'cron(0 20 * * ? *)', Duration: '4h' })))).toHaveLength(0);
  });

  test('secretsmanager rotation lambda and hosted rotation', () => {
    expect(ids(diagnoseTemplate(rot({ RotationRules: { AutomaticallyAfterDays: 30 } })))).toContain('pf-secretsmanager-rotation-lambda');
    expect(ids(diagnoseTemplate(rot({ RotationLambdaARN: LARN, HostedRotationLambda: { RotationType: 'MySQLSingleUser' } }, TR)))).toContain('pf-secretsmanager-rotation-lambda');
    expect(ids(diagnoseTemplate(rot({ RotationLambdaARN: 'my-function' })))).toContain('pf-secretsmanager-rotation-lambda');
    expect(ids(diagnoseTemplate(rot({ HostedRotationLambda: { RotationType: 'Foo' } }, TR)))).toContain('pf-secretsmanager-hosted-rotation');
    expect(ids(diagnoseTemplate(rot({ HostedRotationLambda: { RotationType: 'MySQLSingleUser', MasterSecretArn: { Ref: 'S' } } }, TR)))).toContain('pf-secretsmanager-hosted-rotation');
    expect(ids(diagnoseTemplate(rot({ HostedRotationLambda: { RotationType: 'MySQLMultiUser', MasterSecretArn: { Ref: 'S' }, SuperuserSecretArn: { Ref: 'S' } } }, TR)))).toContain('pf-secretsmanager-hosted-rotation');
    // Runtime under the SecretsManager transform deploys (bench 2026-12-06, #474)
    expect(ids(diagnoseTemplate(rot({ HostedRotationLambda: { RotationType: 'MySQLSingleUser', Runtime: 'python3.9' } }, TR)))).not.toContain('pf-secretsmanager-hosted-rotation');
    expect(ids(diagnoseTemplate(rot({ HostedRotationLambda: { RotationType: 'MySQLMultiUser', SuperuserSecretArn: { Ref: 'S' } } }, TR)))).toHaveLength(0);
    expect(ids(diagnoseTemplate(rot({ HostedRotationLambda: { RotationType: 'MySQLSingleUser' } }, { Transform: ['AWS::Serverless-2016-10-31', 'AWS::SecretsManager-2020-07-23'] })))).toHaveLength(0);
  });

  test('secretsmanager target attachment needs a JSON secret and a known TargetType', () => {
    const att = (secretProps: Record<string, unknown>, targetType = 'AWS::RDS::DBInstance') => ({ Resources: { S: { Type: 'AWS::SecretsManager::Secret', Properties: secretProps }, A: { Type: 'AWS::SecretsManager::SecretTargetAttachment', Properties: { SecretId: { Ref: 'S' }, TargetId: 'db', TargetType: targetType } } } });
    expect(ids(diagnoseTemplate(att({ GenerateSecretString: TEMPLATE }, 'AWS::RDS::Foo')))).toContain('pf-secretsmanager-target-attachment');
    expect(ids(diagnoseTemplate(att({ SecretString: 'not json' })))).toContain('pf-secretsmanager-target-attachment');
    expect(ids(diagnoseTemplate(att({ SecretString: '{"username":"u","password":"p"}' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(att({ GenerateSecretString: TEMPLATE })))).toHaveLength(0);
  });

  const param = (props: Record<string, unknown>) => ({ Resources: { P: { Type: 'AWS::SSM::Parameter', Properties: { Type: 'String', Value: 'v', ...props } } } });

  test('ssm parameter name: prefixes, slashes, charset, region-dependent length', () => {
    for (const bad of ['awsFoo', '/Aws/x', 'ssm-x', '/cdkpf/foo/', '//x', 'my param', 'a:b', 'パラメータ']) {
      expect(ids(diagnoseTemplate(param({ Name: bad })))).toContain('pf-ssm-parameter-name');
    }
    expect(ids(diagnoseTemplate(param({ Name: '/cdkpf/awesome/x.y_z-1' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(param({ Name: '/' + 'a'.repeat(962) }), 'ap-northeast-1'))).toContain('pf-ssm-parameter-name');
    expect(ids(diagnoseTemplate(param({ Name: '/' + 'a'.repeat(961) }), 'ap-northeast-1'))).toHaveLength(0);
    expect(ids(diagnoseTemplate(param({ Name: '/' + 'a'.repeat(962) }), 'us-east-1'))).toHaveLength(0);
  });

  test('ssm parameter tier, allowed pattern, value and data type', () => {
    expect(ids(diagnoseTemplate(param({ Value: 'x'.repeat(4097) })))).toContain('pf-ssm-parameter-tier');
    expect(ids(diagnoseTemplate(param({ Tier: 'Advanced', Value: 'x'.repeat(4097) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(param({ Tier: 'Intelligent-Tiering', Value: 'x'.repeat(8193) })))).toContain('pf-ssm-parameter-tier');
    expect(ids(diagnoseTemplate(param({ Type: 'StringList', Value: '1,abc', AllowedPattern: '^\\d+$' })))).toContain('pf-ssm-parameter-allowed-pattern');
    expect(ids(diagnoseTemplate(param({ Value: 'abc', AllowedPattern: '([' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(param({ Value: 'abc', AllowedPattern: '^(?!x).*$' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(param({ Value: '' })))).toContain('pf-ssm-parameter-value');
    expect(ids(diagnoseTemplate(param({ DataType: 'Text' })))).toContain('pf-ssm-parameter-value');
    expect(ids(diagnoseTemplate(param({ Type: 'StringList', DataType: 'aws:ec2:image', Value: 'ami-0123456789abcdef0' })))).toContain('pf-ssm-parameter-value');
    expect(ids(diagnoseTemplate(param({ DataType: 'aws:ec2:image', Value: 'not-an-ami' })))).toContain('pf-ssm-parameter-value');
    expect(ids(diagnoseTemplate(param({ DataType: 'aws:ec2:image', Value: 'ami-0123456789abcdef0' })))).toHaveLength(0);
  });

  test('ssm parameter policies as string and as object', () => {
    const pol = (p: unknown) => param({ Tier: 'Advanced', Policies: typeof p === 'string' ? p : JSON.stringify(p) });
    const EXP = (ts = '2030-01-01T00:00:00.000Z') => ({ Type: 'Expiration', Version: '1.0', Attributes: { Timestamp: ts } });
    expect(ids(diagnoseTemplate(pol('not json')))).toContain('pf-ssm-parameter-policies');
    expect(ids(diagnoseTemplate(pol(EXP())))).toContain('pf-ssm-parameter-policies');
    expect(ids(diagnoseTemplate(pol(Array.from({ length: 11 }, (_, i) => ({ Type: 'NoChangeNotification', Version: '1.0', Attributes: { After: String(i + 1), Unit: 'Days' } })))))).toContain('pf-ssm-parameter-policies');
    expect(ids(diagnoseTemplate(pol([EXP(), EXP('2031-01-01T00:00:00.000Z')])))).toContain('pf-ssm-parameter-policies');
    expect(ids(diagnoseTemplate(pol([{ Type: 'ExpirationNotification', Version: '1.0', Attributes: { Before: '1', Unit: 'Days' } }])))).toContain('pf-ssm-parameter-policies');
    expect(ids(diagnoseTemplate(pol([EXP('tomorrow')])))).toContain('pf-ssm-parameter-policies');
    expect(ids(diagnoseTemplate(pol([EXP(), { Type: 'ExpirationNotification', Version: '1.0', Attributes: { Before: '1', Unit: 'Weeks' } }])))).toContain('pf-ssm-parameter-policies');
    expect(ids(diagnoseTemplate(pol([EXP(), { Type: 'ExpirationNotification', Version: '1.0', Attributes: { Before: '0', Unit: 'Days' } }])))).toContain('pf-ssm-parameter-policies');
    expect(ids(diagnoseTemplate(pol([{ Type: 'Expiration', Version: '2.0', Attributes: { Timestamp: '2030-01-01T00:00:00Z' } }])))).toContain('pf-ssm-parameter-policies');
    expect(ids(diagnoseTemplate(param({ Tier: 'Advanced', Policies: [{ Type: 'Foo', Version: '1.0', Attributes: {} }] })))).toContain('pf-ssm-parameter-policies');
    expect(ids(diagnoseTemplate(pol([EXP('2030-01-01T00:00:00+09:00'), { Type: 'NoChangeNotification', Version: '1.0', Attributes: { After: 5, Unit: 'hours' } }])))).toHaveLength(0);
  });

  const CMD = (over: Record<string, unknown> = {}) => ({ schemaVersion: '2.2', description: 'd', mainSteps: [{ action: 'aws:runShellScript', name: 'run', inputs: { runCommand: ['echo hi'] } }], ...over });
  const AUTO = (over: Record<string, unknown> = {}) => ({ schemaVersion: '0.3', description: 'd', mainSteps: [{ name: 'sleep', action: 'aws:sleep', inputs: { Duration: 'PT1S' } }], ...over });
  const doc = (props: Record<string, unknown>) => ({ Resources: { D: { Type: 'AWS::SSM::Document', Properties: { Content: CMD(), DocumentType: 'Command', ...props } } } });

  test('ssm document name and schema table', () => {
    expect(ids(diagnoseTemplate(doc({ Name: 'Amazon-x' })))).toContain('pf-ssm-document-name');
    expect(ids(diagnoseTemplate(doc({ Name: 'awsfoo' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate({ Resources: { D: { Type: 'AWS::SSM::Document', Properties: { Content: CMD() } } } }))).toContain('pf-ssm-document-schema');
    expect(ids(diagnoseTemplate({ Resources: { D: { Type: 'AWS::SSM::Document', Properties: { Content: AUTO() } } } }))).toContain('pf-ssm-document-schema');
    expect(ids(diagnoseTemplate(doc({ Content: CMD(), DocumentType: 'Session' })))).toContain('pf-ssm-document-schema');
    expect(ids(diagnoseTemplate(doc({ Content: CMD(), DocumentType: 'ChangeCalendar' })))).toContain('pf-ssm-document-schema');
    expect(ids(diagnoseTemplate(doc({ DocumentFormat: 'TEXT' })))).toContain('pf-ssm-document-schema');
    expect(ids(diagnoseTemplate(doc({ Content: CMD(), DocumentType: 'ApplicationConfiguration' })))).toContain('pf-ssm-document-schema');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ schemaVersion: '2.0', mainSteps: [{ action: 'aws:softwareInventory', name: 'inv', inputs: {} }] }), DocumentType: 'Policy' })))).toHaveLength(0);
  });

  test('ssm document content DSL', () => {
    const yaml = 'schemaVersion: "2.2"\ndescription: d\nmainSteps:\n- action: aws:runShellScript\n  name: run\n  inputs:\n    runCommand:\n    - echo hi\n';
    expect(ids(diagnoseTemplate(doc({ Content: yaml })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: yaml, DocumentFormat: 'YAML' })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(doc({ Content: JSON.stringify(CMD()) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(doc({ Content: { schemaVersion: '2.2', description: 'd' } })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ runtimeConfig: {} }) })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: { schemaVersion: '1.2', description: 'd' } })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: { schemaVersion: '1.2', description: 'd', runtimeConfig: { 'aws:nope': {} } } })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ mainSteps: [{ action: 'aws:runShellScript', name: 'run', inputs: {} }, { action: 'aws:runShellScript', name: 'run', inputs: {} }] }) })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ mainSteps: [{ action: 'aws:runShellScript', name: 'run step!', inputs: {} }] }) })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ mainSteps: [{ action: 'aws:runShellScript', inputs: {} }] }) })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ parameters: { my_param: { type: 'String' } } }) })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ parameters: { x: { type: 'Float' } } }) })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ parameters: { x: { default: 'a' } } }) })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ parameters: { x: { type: 'Boolean', default: 'true' } } }) })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ parameters: { x: { type: 'Integer', default: 'abc' } } }) })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ parameters: { x: { type: 'Integer', default: 5 }, y: { type: 'StringList', default: ['a'] }, z: { type: 'Boolean', default: true } } }) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ mainSteps: [{ action: 'aws:runShellScript', name: 'run', inputs: { runCommand: ['{{ nope }}'] } }] }) })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ mainSteps: [{ action: 'aws:runShellScript', name: 'run', inputs: { runCommand: ['{{ ssm:x }} {{ global:REGION }}'] } }] }) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(doc({ Content: CMD({ mainSteps: [{ action: 'aws:runShellScript', name: 'run', precondition: { StringEquals: ['platformType', 'linux'] }, inputs: { runCommand: ['echo'] } }] }) })))).toContain('pf-ssm-document-content');
    const auto = (over: Record<string, unknown>) => doc({ Content: AUTO(over), DocumentType: 'Automation' });
    expect(ids(diagnoseTemplate(auto({ mainSteps: [{ name: 's', action: 'aws:runShellScript', inputs: {} }] })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(auto({ mainSteps: [{ name: 's', action: 'aws:sleep', inputs: { Duration: 'PT1S' }, nextStep: 'nope' }] })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(auto({ mainSteps: [{ name: 's', action: 'aws:sleep', inputs: { Duration: 'PT1S' }, onFailure: 'step:nope' }] })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(auto({ mainSteps: [{ name: 's', action: 'aws:sleep', inputs: { Duration: 'PT1S' }, onFailure: 'Abort', isEnd: true }] })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(auto({ mainSteps: [{ name: 's', action: 'aws:sleep', inputs: { Duration: 'PT1S' }, isEnd: true, nextStep: 't' }, { name: 't', action: 'aws:sleep', inputs: { Duration: 'PT1S' } }] })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(auto({ outputs: ['nope.Out'] })))).toContain('pf-ssm-document-content');
    const sess = (c: Record<string, unknown>) => doc({ Content: { schemaVersion: '1.0', description: 'd', ...c }, DocumentType: 'Session' });
    expect(ids(diagnoseTemplate(sess({ inputs: {} })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(sess({ sessionType: 'Port' })))).toContain('pf-ssm-document-content');
    expect(ids(diagnoseTemplate(sess({ sessionType: 'Port', properties: { portNumber: '22' } })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(sess({ sessionType: 'Standard_Stream', inputs: {} })))).toHaveLength(0);
  });

  const mw = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({ Resources: { W: { Type: 'AWS::SSM::MaintenanceWindow', Properties: { Name: 'cdkpf-probe', AllowUnassociatedTargets: false, Schedule: 'cron(0 4 ? * SUN *)', Duration: 4, Cutoff: 1, ...props } }, ...extra } });

  test('ssm maintenance window schedule, offset, dates and time zone', () => {
    for (const bad of ['every day', 'rate( 1 day )', 'rate(2  days)', 'rate(30 seconds)', 'rate(0 days)', 'at(2030-01-01T00:00:00Z)', 'at(2030-01-01)', 'cron(0 4)', 'cron(0 25 ? * SUN *)', 'cron(60 4 ? * SUN *)', 'cron(0 4 32 * ? *)', 'cron(0 4 ? 13 SUN *)', 'cron(0 4 ? * 8 *)', 'cron(0 4 ? * SUN#6 *)', 'cron(0 4 ? * ? *)', 'cron(0 4 1 * 1 *)', 'cron(0 4 * * * *)']) {
      expect(ids(diagnoseTemplate(mw({ Schedule: bad })))).toContain('pf-ssm-maintenance-window-schedule');
    }
    for (const ok of ['rate(1minute)', 'Rate(1 day)', 'rate(4 minutes)', 'at(2030-01-01T00:00)', 'AT(2030-01-01T00:00:00)', 'cron( 0 4 ? * SUN * )', 'CRON(0 4 ? * SUN *)', 'cron(0 0 4 ? * SUN *)', 'cron(0 4 ? * SUN * * *)', 'cron(0 4 ? * MON-FRI *)', 'cron(0 4 L * ? *)', 'cron(0 4 3W * ? *)', 'cron(0 4 ? * 6L *)', 'cron(0 4 ? * SUN#5 *)', 'cron(0 4 ? jan sun *)', 'cron(0 4 ? * SUN 2200)']) {
      expect(ids(diagnoseTemplate(mw({ Schedule: ok })))).toHaveLength(0);
    }
    expect(ids(diagnoseTemplate(mw({ Schedule: 'rate(1 day)', ScheduleOffset: 2 })))).toContain('pf-ssm-maintenance-window-schedule');
    expect(ids(diagnoseTemplate(mw({ Schedule: 'cron(0 4 ? * SUN *)', ScheduleOffset: 2 })))).toContain('pf-ssm-maintenance-window-schedule');
    expect(ids(diagnoseTemplate(mw({ Schedule: 'cron(0 4 ? * 6L *)', ScheduleOffset: 2 })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(mw({ StartDate: '2030/01/01' })))).toContain('pf-ssm-maintenance-window-schedule');
    expect(ids(diagnoseTemplate(mw({ StartDate: '2030-01-01T00:00:00' })))).toContain('pf-ssm-maintenance-window-schedule');
    expect(ids(diagnoseTemplate(mw({ StartDate: '2030-01-02T00:00:00Z', EndDate: '2030-01-01T00:00:00Z' })))).toContain('pf-ssm-maintenance-window-schedule');
    expect(ids(diagnoseTemplate(mw({ StartDate: '2030-01-01T00:00:00Z', EndDate: '2030-01-01T00:00:00Z' })))).toContain('pf-ssm-maintenance-window-schedule');
    expect(ids(diagnoseTemplate(mw({ StartDate: '2030-01-01T00:00:00+09:00', EndDate: '2030-06-01T00:00:00+09:00' })))).toHaveLength(0);
    for (const bad of ['Tokyo', 'asia/tokyo', 'Asia/Tokyo ', 'America/New York', 'Asia/Tokyo/x', 'GMT+9', 'UTC+9']) {
      expect(ids(diagnoseTemplate(mw({ ScheduleTimezone: bad })))).toContain('pf-ssm-maintenance-window-schedule');
    }
    for (const ok of ['Asia/Tokyo', 'Japan', 'UTC', 'Etc/GMT+9', 'US/Pacific', 'America/Argentina/Buenos_Aires', '+09:00', '-12:00', '+0900']) {
      expect(ids(diagnoseTemplate(mw({ ScheduleTimezone: ok })))).toHaveLength(0);
    }
  });

  test('ssm maintenance window task and target pairing', () => {
    const task = (p: Record<string, unknown>) => mw({}, { T: { Type: 'AWS::SSM::MaintenanceWindowTask', Properties: { WindowId: { Ref: 'W' }, TaskType: 'RUN_COMMAND', TaskArn: 'AWS-RunShellScript', Priority: 1, ...p } } });
    const TGT = [{ Key: 'InstanceIds', Values: ['i-0123456789abcdef0'] }];
    expect(ids(diagnoseTemplate(task({ Targets: TGT, MaxErrors: '1' })))).toContain('pf-ssm-maintenance-window-task');
    expect(ids(diagnoseTemplate(task({ TaskType: 'AUTOMATION', TaskArn: 'AWS-RestartEC2Instance', MaxConcurrency: '1' })))).toContain('pf-ssm-maintenance-window-task');
    expect(ids(diagnoseTemplate(task({ Targets: TGT, MaxConcurrency: '1', MaxErrors: '1', TaskInvocationParameters: { MaintenanceWindowAutomationParameters: { DocumentVersion: '1' } } })))).toContain('pf-ssm-maintenance-window-task');
    expect(ids(diagnoseTemplate(task({ Targets: [{ Key: 'tag:x', Values: ['y'] }], MaxConcurrency: '1', MaxErrors: '1' })))).toContain('pf-ssm-maintenance-window-task');
    expect(ids(diagnoseTemplate(task({ Targets: TGT, MaxConcurrency: '1', MaxErrors: '1', TaskInvocationParameters: { MaintenanceWindowRunCommandParameters: { NotificationConfig: { NotificationArn: 'arn:aws:sns:us-east-1:123456789012:t' } } } })))).toContain('pf-ssm-maintenance-window-task');
    expect(ids(diagnoseTemplate(task({ TaskType: 'AUTOMATION', TaskArn: 'AWS-RestartEC2Instance', TaskInvocationParameters: { MaintenanceWindowAutomationParameters: { DocumentVersion: '1' } } })))).toHaveLength(0);
    const tgt = (p: Record<string, unknown>) => mw({}, { G: { Type: 'AWS::SSM::MaintenanceWindowTarget', Properties: { WindowId: { Ref: 'W' }, ResourceType: 'INSTANCE', ...p } } });
    expect(ids(diagnoseTemplate(tgt({ Targets: [{ Key: 'InstanceIds', Values: ['i-0123456789abcdef0'] }, { Key: 'tag:x', Values: ['y'] }] })))).toContain('pf-ssm-maintenance-window-target');
    expect(ids(diagnoseTemplate(tgt({ ResourceType: 'RESOURCE_GROUP', Targets: [{ Key: 'tag:x', Values: ['y'] }] })))).toContain('pf-ssm-maintenance-window-target');
    expect(ids(diagnoseTemplate(tgt({ ResourceType: 'RESOURCE_GROUP', Targets: [{ Key: 'resource-groups:ResourceTypeFilters', Values: ['AWS::EC2::Instance'] }] })))).toContain('pf-ssm-maintenance-window-target');
    expect(ids(diagnoseTemplate(tgt({ ResourceType: 'RESOURCE_GROUP', Targets: [{ Key: 'resource-groups:Name', Values: ['g'] }, { Key: 'resource-groups:ResourceTypeFilters', Values: ['AWS::EC2::Instance'] }] })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(tgt({ Targets: [{ Key: 'tag:x', Values: ['y'] }, { Key: 'tag-key', Values: ['z'] }] })))).toHaveLength(0);
  });

  const assoc = (props: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({ Resources: { A: { Type: 'AWS::SSM::Association', Properties: { Name: 'AWS-RunShellScript', Targets: [{ Key: 'tag:cdkpf', Values: ['probe'] }], Parameters: { commands: ['echo hi'] }, ...props } }, ...extra } });

  test('ssm association schedule acceptance set', () => {
    for (const bad of ['rate(1 hours)', 'rate(2 hour)', 'rate(2 weeks)', 'rate(29 minutes)', 'every day', 'cron(0/10 * * * ? *)', 'cron(15/30 * * * ? *)', 'cron(0 8 ? * MON-FRI *)', 'cron(0 8 ? * MON,TUE *)', 'cron(0 8 ? 1 MON *)', 'cron(0 8 15 * ? *)', 'cron(0 8 L * ? *)', 'cron(0 8 ? * * 2030)', 'cron(0 0/3 * * ? *)', 'cron(0 2/4 * * ? *)', 'cron(0 8-10 ? * * *)', 'cron(0 0/2 ? * MON *)', 'cron(0 * * * ? *)', 'cron(0 8 * * SUN *)', 'cron(0 8 ? * ? *)', 'cron(0 8 * * * *)', 'cron(0 24 ? * MON *)', 'cron(0 8 ? * TUE#6 *)', 'cron(30 0 8 ? * SUN *)', 'cron(0 8)']) {
      expect(ids(diagnoseTemplate(assoc({ ScheduleExpression: bad })))).toContain('pf-ssm-association-schedule');
    }
    for (const ok of ['rate(30 minutes)', 'rate(45 minutes)', 'rate(1 hour)', 'rate(3 hours)', 'rate(30 days)', 'cron(0/30 * * * ? *)', 'cron(0 0/1 * * ? *)', 'cron(0 0/24 * * ? *)', 'cron(0 8 * * ? *)', 'cron(0 8 ? * * *)', 'cron(15 8 ? * SUN *)', 'cron(0 8 ? * 7 *)', 'cron(0 8 ? * mon *)', 'cron(0 8 ? * TUE#3 *)', 'cron(0 8 ? * 3L *)', 'cron(0 8 ? * SUNL *)', 'cron(0 8 1/1 * ? *)', 'cron(0 0 0/12 * * ? *)']) {
      expect(ids(diagnoseTemplate(assoc({ ScheduleExpression: ok })))).toHaveLength(0);
    }
    expect(ids(diagnoseTemplate(assoc({ ScheduleExpression: 'at(2030-01-01T00:00:00)' })))).toContain('pf-ssm-association-schedule');
    expect(ids(diagnoseTemplate(assoc({ ScheduleExpression: 'at(2030-01-01T00:00:00Z)', ApplyOnlyAtCronInterval: true })))).toContain('pf-ssm-association-schedule');
    expect(ids(diagnoseTemplate(assoc({ ScheduleExpression: 'at(2030-01-01T00:00)', ApplyOnlyAtCronInterval: true })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(assoc({ ScheduleExpression: 'rate(1 day)', ApplyOnlyAtCronInterval: true })))).toContain('pf-ssm-association-schedule');
    expect(ids(diagnoseTemplate(assoc({ ApplyOnlyAtCronInterval: true })))).toContain('pf-ssm-association-schedule');
    expect(ids(diagnoseTemplate(assoc({ ScheduleExpression: 'cron(0 0 ? * THU#2 *)', ScheduleOffset: 2 })))).toContain('pf-ssm-association-schedule');
    expect(ids(diagnoseTemplate(assoc({ ScheduleExpression: 'cron(0 0 ? * THU *)', ApplyOnlyAtCronInterval: true, ScheduleOffset: 2 })))).toContain('pf-ssm-association-schedule');
    expect(ids(diagnoseTemplate(assoc({ ScheduleExpression: 'cron(0 0 ? * 3L *)', ApplyOnlyAtCronInterval: true, ScheduleOffset: 2 })))).toHaveLength(0);
  });

  test('ssm association targets and document cross-checks', () => {
    expect(ids(diagnoseTemplate(assoc({ Targets: undefined })))).toContain('pf-ssm-association-targets');
    expect(ids(diagnoseTemplate(assoc({ Targets: [{ Key: 'tag:x', Values: [''] }] })))).toContain('pf-ssm-association-targets');
    expect(ids(diagnoseTemplate(assoc({ Targets: [{ Key: 'InstanceIds', Values: ['abc'] }] })))).toContain('pf-ssm-association-targets');
    expect(ids(diagnoseTemplate(assoc({ Targets: [{ Key: 'InstanceIds', Values: ['*'] }] })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(assoc({ Targets: [{ Key: 'resource-groups:name', Values: ['g'] }, { Key: 'tag-key', Values: ['k'] }] })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(assoc({ DocumentVersion: '$DEFAULT' })))).toContain('pf-ssm-association-document');
    expect(ids(diagnoseTemplate(assoc({ Name: 'arn:aws:ssm:us-west-2:123456789012:document/My-Doc' }), 'us-east-1'))).toContain('pf-ssm-association-document');
    const withDoc = (assocProps: Record<string, unknown>, docProps: Record<string, unknown>) => assoc({ Name: { Ref: 'D' }, Parameters: undefined, ...assocProps }, { D: { Type: 'AWS::SSM::Document', Properties: { DocumentType: 'Command', Content: CMD(), ...docProps } } });
    expect(ids(diagnoseTemplate(withDoc({}, { DocumentType: 'Session', Content: { schemaVersion: '1.0', description: 'd', sessionType: 'Standard_Stream', inputs: {} } })))).toContain('pf-ssm-association-document');
    expect(ids(diagnoseTemplate(withDoc({ DocumentVersion: '2' }, {})))).toContain('pf-ssm-association-document');
    expect(ids(diagnoseTemplate(withDoc({ DocumentVersion: '1' }, {})))).toHaveLength(0);
    expect(ids(diagnoseTemplate(withDoc({ Parameters: { foo: ['x'] } }, {})))).toContain('pf-ssm-association-document');
    expect(ids(diagnoseTemplate(withDoc({}, { Content: CMD({ parameters: { msg: { type: 'String' } }, mainSteps: [{ action: 'aws:runShellScript', name: 'run', inputs: { runCommand: ['{{ msg }}'] } }] }) })))).toContain('pf-ssm-association-document');
    expect(ids(diagnoseTemplate(withDoc({ Parameters: { msg: ['hi'] } }, { Content: CMD({ parameters: { msg: { type: 'String' } }, mainSteps: [{ action: 'aws:runShellScript', name: 'run', inputs: { runCommand: ['{{ msg }}'] } }] }) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(withDoc({ SyncCompliance: 'MANUAL' }, {})))).toContain('pf-ssm-association-document');
    expect(ids(diagnoseTemplate(withDoc({ SyncCompliance: 'MANUAL' }, { Content: CMD({ parameters: { AssociationId: { type: 'String', default: '' } } }) })))).toHaveLength(0);
    expect(ids(diagnoseTemplate(withDoc({}, { DocumentType: 'Automation', Content: AUTO() })))).toContain('pf-ssm-association-document');
    expect(ids(diagnoseTemplate(withDoc({ AutomationTargetParameterName: 'InstanceId' }, { DocumentType: 'Automation', Content: AUTO({ parameters: { InstanceId: { type: 'String', default: '' } } }) })))).toHaveLength(0);
  });

  test('ssm rate-controlled automation association takes one tag or resource group', () => {
    const RULE = 'pf-ssm-association-automation-single-target';
    const auto = (targets: unknown, extra: Record<string, unknown> = {}) => assoc(
      { Name: { Ref: 'D' }, Parameters: undefined, AutomationTargetParameterName: 'InstanceId', Targets: targets },
      { D: { Type: 'AWS::SSM::Document', Properties: { DocumentType: 'Automation', Content: AUTO({ parameters: { InstanceId: { type: 'String', default: '' } } }) } }, ...extra },
    );
    // the fail fixture covers several tag values; these are the branches it cannot reach
    expect(ids(diagnoseTemplate(auto([{ Key: 'tag:a', Values: ['x'] }, { Key: 'tag:b', Values: ['y'] }])))).toEqual([RULE]);
    expect(ids(diagnoseTemplate(auto([{ Key: 'resource-groups:Name', Values: ['g1', 'g2'] }])))).toEqual([RULE]);
    expect(ids(diagnoseTemplate(auto([{ Key: 'resource-groups:Name', Values: ['g1'] }])))).toHaveLength(0);
    // InstanceIds values have no documented limit here
    expect(ids(diagnoseTemplate(auto([{ Key: 'InstanceIds', Values: ['i-0123456789abcdef0', 'i-0123456789abcdef1'] }])))).toHaveLength(0);
    // a list whose length the template does not show is left alone
    const p = { Ids: { Type: 'CommaDelimitedList' } };
    expect(ids(diagnoseTemplate({ Parameters: p, ...auto([{ Key: 'tag:a', Values: { Ref: 'Ids' } }]) }))).toHaveLength(0);
    expect(ids(diagnoseTemplate({ Conditions: { C: { 'Fn::Equals': ['a', 'b'] } }, ...auto([{ Key: 'tag:a', Values: ['x', { 'Fn::If': ['C', 'y', { Ref: 'AWS::NoValue' }] }] }]) }))).toHaveLength(0);
    // a Command association runs every tag value it is given
    expect(ids(diagnoseTemplate(assoc({ Targets: [{ Key: 'tag:Name', Values: ['a', 'b', 'c'] }] })))).toHaveLength(0);
  });
});

/**
 * WAFv2 ルールのうち、fail フィクスチャ 1 枚では踏めない分岐。
 * ap-northeast-1 / 123456789012 で評価する（リージョン・アカウント束縛の分岐を踏むため）。
 */
describe('wafv2 rules', () => {
  const R = 'ap-northeast-1';
  const ACCT = '123456789012';
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const fires = (tpl: unknown, id: string, region = R) => expect(ids(diagnoseTemplate(tpl, region))).toContain(id);
  const silent = (tpl: unknown, id: string, region = R) => expect(ids(diagnoseTemplate(tpl, region))).not.toContain(id);
  const VIS = (m: string) => ({ SampledRequestsEnabled: false, CloudWatchMetricsEnabled: false, MetricName: m });
  const TT = [{ Priority: 0, Type: 'NONE' }];
  const LOWER = [{ Priority: 0, Type: 'LOWERCASE' }];
  type Obj = Record<string, unknown>;
  const rule = (name: string, prio: number, stmt: Obj, extra: Obj = {}) =>
    ({ Name: name, Priority: prio, Statement: stmt, Action: { Block: {} }, VisibilityConfig: VIS(name), ...extra });
  const mrule = (name: string, prio: number, stmt: Obj, extra: Obj = {}) =>
    ({ Name: name, Priority: prio, Statement: stmt, OverrideAction: { None: {} }, VisibilityConfig: VIS(name), ...extra });
  const webacl = (rules: unknown[], over: Obj = {}, scope = 'REGIONAL') => ({ Type: 'AWS::WAFv2::WebACL', Properties: { Name: 'w', Scope: scope, DefaultAction: { Allow: {} }, VisibilityConfig: VIS('w'), Rules: rules, ...over } });
  const acl = (rules: unknown[], over: Obj = {}, extra: Obj = {}) => ({ Resources: { W: webacl(rules, over), ...extra } });
  const rg = (rules: unknown[], over: Obj = {}) => ({ Resources: { G: { Type: 'AWS::WAFv2::RuleGroup', Properties: { Name: 'g', Scope: 'REGIONAL', Capacity: 100, VisibilityConfig: VIS('g'), Rules: rules, ...over } } } });
  const ipset = (addrs: string[], ver = 'IPV4', over: Obj = {}) => ({ Resources: { I: { Type: 'AWS::WAFv2::IPSet', Properties: { Name: 'i', Scope: 'REGIONAL', IPAddressVersion: ver, Addresses: addrs, ...over } } } });
  const geo = { GeoMatchStatement: { CountryCodes: ['AQ'] } };
  const xss = { XssMatchStatement: { FieldToMatch: { UriPath: {} }, TextTransformations: TT } };
  const bm = (over: Obj = {}, field: Obj = { UriPath: {} }) => ({ ByteMatchStatement: { FieldToMatch: field, PositionalConstraint: 'CONTAINS', SearchString: 'bad', TextTransformations: TT, ...over } });
  const mrg = (over: Obj = {}) => ({ ManagedRuleGroupStatement: { VendorName: 'AWS', Name: 'AWSManagedRulesCommonRuleSet', ...over } });
  const rb = (over: Obj = {}) => ({ RateBasedStatement: { Limit: 100, AggregateKeyType: 'IP', ...over } });
  const ga = (x: string) => ({ 'Fn::GetAtt': [x, 'Arn'] });
  const ipArn = (scope = 'regional', region = R, acct = ACCT) => `arn:aws:wafv2:${region}:${acct}:${scope}/ipset/x/11111111-2222-3333-4444-555555555555`;
  const assoc = (res: unknown, aclArn: unknown = ga('W'), extra: Obj = {}) => ({ Resources: { W: webacl([]), A: { Type: 'AWS::WAFv2::WebACLAssociation', Properties: { ResourceArn: res, WebACLArn: aclArn } }, ...extra } });
  const logcfg = (dests: unknown[], over: Obj = {}, extra: Obj = {}, res: unknown = ga('W')) => ({ Resources: { W: webacl([]), L: { Type: 'AWS::WAFv2::LoggingConfiguration', Properties: { ResourceArn: res, LogDestinationConfigs: dests, ...over } }, ...extra } });
  const atp = (over: Obj = {}) => ({ AWSManagedRulesATPRuleSet: { LoginPath: '/login', RequestInspection: { PayloadType: 'JSON', UsernameField: { Identifier: '/u' }, PasswordField: { Identifier: '/p' } }, ...over } });

  test('scope-region: every entity type, silent in us-east-1', () => {
    const SR = 'pf-wafv2-scope-region';
    fires(rg([], { Scope: 'CLOUDFRONT' }), SR);
    fires(ipset(['10.0.0.0/8'], 'IPV4', { Scope: 'CLOUDFRONT' }), SR);
    fires({ Resources: { X: { Type: 'AWS::WAFv2::RegexPatternSet', Properties: { Name: 'x', Scope: 'CLOUDFRONT', RegularExpressionList: ['a+'] } } } }, SR);
    silent(acl([], {}, {}), SR);
    silent({ Resources: { W: webacl([], {}, 'CLOUDFRONT') } }, SR, 'us-east-1');
  });

  test('reference-arn: scope, region, account and in-template mismatches', () => {
    const RA = 'pf-wafv2-reference-arn';
    const ref = (arn: unknown) => acl([rule('r', 1, { IPSetReferenceStatement: { Arn: arn } })]);
    fires(ref(ipArn('global', 'us-east-1')), RA);
    fires(ref(ipArn('regional', 'us-east-1')), RA);
    fires(ref(ipArn('regional', R, '111111111111')), RA);
    fires(ref('not-an-arn'), RA);
    fires(ref(`arn:aws:wafv2:${R}:${ACCT}:regional/rulegroup/x/11111111-2222-3333-4444-555555555555`), RA);
    silent(ref(ipArn()), RA);
    const I = { Type: 'AWS::WAFv2::IPSet', Properties: { Name: 'i', Scope: 'CLOUDFRONT', IPAddressVersion: 'IPV4', Addresses: ['10.0.0.0/8'] } };
    fires(acl([rule('r', 1, { IPSetReferenceStatement: { Arn: ga('I') } })], {}, { I }), RA);
    fires(acl([rule('r', 1, { IPSetReferenceStatement: { Arn: ga('G') } })], {}, { G: rg([]).Resources.G }), RA);
    silent(acl([rule('r', 1, { IPSetReferenceStatement: { Arn: ga('I') } })], {}, { I: { ...I, Properties: { ...I.Properties, Scope: 'REGIONAL' } } }), RA);
    // nested reference inside And
    fires(acl([rule('r', 1, { AndStatement: { Statements: [geo, { RegexPatternSetReferenceStatement: { Arn: `arn:aws:wafv2:eu-west-1:${ACCT}:regional/regexpatternset/x/11111111-2222-3333-4444-555555555555`, FieldToMatch: { UriPath: {} }, TextTransformations: TT } }] } })]), RA);
  });

  test('association-resource-arn: supported formats, region, account, Amplify, in-template types', () => {
    const AR = 'pf-wafv2-association-resource-arn';
    fires(assoc(`arn:aws:elasticloadbalancing:${R}:${ACCT}:loadbalancer/net/x/50dc6c495c0c9188`), AR);
    fires(assoc(`arn:aws:apigateway:${R}::/apis/abcdef1234/stages/prod`), AR);
    fires(assoc(`arn:aws:apigateway:${R}::/restapis/abcdef1234`), AR);
    fires(assoc(`arn:aws:elasticloadbalancing:us-east-1:${ACCT}:loadbalancer/app/x/50dc6c495c0c9188`), AR);
    fires(assoc(`arn:aws:elasticloadbalancing:${R}:111111111111:loadbalancer/app/x/50dc6c495c0c9188`), AR);
    fires(assoc(`arn:aws:amplify:${R}:${ACCT}:apps/d123`), AR);
    silent(assoc(`arn:aws:amplify:us-east-1:${ACCT}:apps/d123`), AR, 'us-east-1');
    silent(assoc(`arn:aws:elasticloadbalancing:${R}:${ACCT}:loadbalancer/app/x/50dc6c495c0c9188`), AR);
    silent(assoc(`arn:aws:apigateway:${R}::/restapis/abcdef1234/stages/prod`), AR);
    silent(assoc(`arn:aws:cognito-idp:${R}:${ACCT}:userpool/${R}_abc`), AR);
    fires(assoc(ga('D'), ga('W'), { D: { Type: 'AWS::CloudFront::Distribution', Properties: { DistributionConfig: { Enabled: true, DefaultCacheBehavior: { TargetOriginId: 'o', ViewerProtocolPolicy: 'allow-all' }, Origins: [{ Id: 'o', DomainName: 'x.example.com', CustomOriginConfig: { OriginProtocolPolicy: 'https-only' } }] } } } }), AR);
    fires(assoc(ga('LB'), ga('W'), { LB: { Type: 'AWS::ElasticLoadBalancingV2::LoadBalancer', Properties: { Type: 'network', Subnets: ['subnet-1'] } } }), AR);
    silent(assoc(ga('LB'), ga('W'), { LB: { Type: 'AWS::ElasticLoadBalancingV2::LoadBalancer', Properties: { Type: 'application', Subnets: ['subnet-1', 'subnet-2'] } } }), AR);
    fires(assoc({ Ref: 'St' }, ga('W'), { St: { Type: 'AWS::ApiGateway::Stage', Properties: { RestApiId: 'abc', StageName: 'prod' } } }), AR);
  });

  test('association-webacl-arn: entity type and region', () => {
    const AW = 'pf-wafv2-association-webacl-arn';
    const stage = `arn:aws:apigateway:${R}::/restapis/abcdef1234/stages/prod`;
    fires(assoc(stage, `arn:aws:wafv2:${R}:${ACCT}:regional/rulegroup/x/11111111-2222-3333-4444-555555555555`), AW);
    fires(assoc(stage, `arn:aws:wafv2:us-east-1:${ACCT}:global/webacl/x/11111111-2222-3333-4444-555555555555`), AW);
    silent(assoc(stage, `arn:aws:wafv2:${R}:${ACCT}:regional/webacl/x/11111111-2222-3333-4444-555555555555`), AW);
    silent(assoc(stage), AW);
    fires(assoc(stage, ga('G'), { G: rg([]).Resources.G }), AW);
  });

  test('logging-destination: count, ARN kinds, prefix, region, account, generated names', () => {
    const LD = 'pf-wafv2-logging-destination';
    const lg = (n: string, region = R, acct = ACCT) => `arn:aws:logs:${region}:${acct}:log-group:${n}`;
    // two log group destinations deploy (#474, pass.474)
    silent(logcfg([lg('aws-waf-logs-a'), lg('aws-waf-logs-b')]), LD);
    fires(logcfg([]), LD);
    fires(logcfg(['arn:aws:s3:::plain-bucket']), LD);
    silent(logcfg(['arn:aws:s3:::aws-waf-logs-bucket/prefix/']), LD);
    fires(logcfg([`arn:aws:firehose:${R}:${ACCT}:deliverystream/plain`]), LD);
    silent(logcfg([`arn:aws:firehose:${R}:${ACCT}:deliverystream/aws-waf-logs-x`]), LD);
    fires(logcfg([lg('aws-waf-logs-x', 'us-east-1')]), LD);
    fires(logcfg([lg('aws-waf-logs-x', R, '111111111111')]), LD);
    fires(logcfg([lg('AWS-WAF-LOGS-x')]), LD);
    fires(logcfg([`arn:aws:sqs:${R}:${ACCT}:aws-waf-logs-q`]), LD);
    fires(logcfg(['aws-waf-logs-x']), LD);
    silent(logcfg([lg('aws-waf-logs-x') + ':*']), LD);
    fires(logcfg([ga('B')], {}, { B: { Type: 'AWS::S3::Bucket', Properties: {} } }), LD);
    silent(logcfg([ga('B')], {}, { B: { Type: 'AWS::S3::Bucket', Properties: { BucketName: 'aws-waf-logs-mybucket' } } }), LD);
    fires(logcfg([ga('Q')], {}, { Q: { Type: 'AWS::SQS::Queue', Properties: {} } }), LD);
    fires(logcfg([lg('aws-waf-logs-x')], {}, {}, `arn:aws:wafv2:${R}:${ACCT}:regional/rulegroup/x/11111111-2222-3333-4444-555555555555`), LD);
    // a CLOUDFRONT web ACL logs in us-east-1: an ap-northeast-1 log group is in the wrong region
    fires(logcfg([lg('aws-waf-logs-x')], {}, {}, `arn:aws:wafv2:us-east-1:${ACCT}:global/webacl/x/11111111-2222-3333-4444-555555555555`), LD);
    fires({ Resources: { W: webacl([], {}, 'CLOUDFRONT'), L: { Type: 'AWS::WAFv2::LoggingConfiguration', Properties: { ResourceArn: ga('W'), LogDestinationConfigs: [lg('aws-waf-logs-x')] } } } }, LD, 'us-east-1');
  });

  test('logging-filter-condition / logging-unique / name-unique', () => {
    fires(logcfg([`arn:aws:logs:${R}:${ACCT}:log-group:aws-waf-logs-x`], { LoggingFilter: { DefaultBehavior: 'KEEP', Filters: [{ Behavior: 'DROP', Requirement: 'MEETS_ALL', Conditions: [{}] }] } }), 'pf-wafv2-logging-filter-condition');
    const I = { Type: 'AWS::WAFv2::IPSet', Properties: { Name: 'same', Scope: 'REGIONAL', IPAddressVersion: 'IPV4', Addresses: ['10.0.0.0/8'] } };
    fires({ Resources: { I1: I, I2: I } }, 'pf-wafv2-name-unique');
    silent({ Resources: { I1: I, I2: { ...I, Properties: { ...I.Properties, Scope: 'CLOUDFRONT' } } } }, 'pf-wafv2-name-unique', 'us-east-1');
  });

  test('association-config-scope / cloudfront-only-features', () => {
    fires({ Resources: { W: webacl([], { AssociationConfig: { RequestBody: { API_GATEWAY: { DefaultSizeInspectionLimit: 'KB_32' } } } }, 'CLOUDFRONT') } }, 'pf-wafv2-association-config-scope', 'us-east-1');
    silent({ Resources: { W: webacl([], { AssociationConfig: { RequestBody: { CLOUDFRONT: { DefaultSizeInspectionLimit: 'KB_32' } } } }, 'CLOUDFRONT') } }, 'pf-wafv2-association-config-scope', 'us-east-1');
    const CF = 'pf-wafv2-cloudfront-only-features';
    fires(acl([rule('r', 1, geo, { Action: { Monetize: {} } })]), CF);
    fires({ Resources: { W: webacl([rule('r', 1, geo, { Action: { Monetize: {} } })], {}, 'CLOUDFRONT') } }, CF, 'us-east-1');
    silent({ Resources: { W: webacl([rule('r', 1, geo, { Action: { Monetize: {} } })], { MonetizationConfig: { CurrencyMode: 'CRYPTO' } }, 'CLOUDFRONT') } }, CF, 'us-east-1');
    silent({ Resources: { W: webacl([mrule('r', 1, mrg({ Name: 'AWSManagedRulesATPRuleSet', ManagedRuleGroupConfigs: [atp({ ResponseInspection: { StatusCode: { SuccessCodes: [200], FailureCodes: [401] } } })] }))], {}, 'CLOUDFRONT') } }, CF, 'us-east-1');
  });

  test('rule-unique / rule-action', () => {
    fires(acl([rule('a', 1, geo), rule('a', 2, xss)]), 'pf-wafv2-rule-unique');
    const RA = 'pf-wafv2-rule-action';
    fires(acl([rule('r', 1, geo, { OverrideAction: { None: {} } })]), RA);
    fires(acl([{ Name: 'r', Priority: 1, Statement: geo, VisibilityConfig: VIS('r') }]), RA);
    fires(acl([rule('r', 1, { RuleGroupReferenceStatement: { Arn: `arn:aws:wafv2:${R}:${ACCT}:regional/rulegroup/x/11111111-2222-3333-4444-555555555555` } })]), RA);
    fires(acl([mrule('r', 1, geo)]), RA);
    fires(acl([rule('r', 1, geo, { Action: { Block: {}, Count: {} } })]), RA);
    fires(acl([rule('r', 1, geo, { Action: {} })]), RA);
    fires(acl([], { DefaultAction: {} }), RA);
    fires(acl([], { DefaultAction: { Allow: {}, Block: {} } }), RA);
    fires(acl([rule('r', 1, rb(), { Action: { Allow: {} } })]), RA);
    silent(acl([rule('r', 1, rb(), { Action: { Count: {} } })]), RA);
    fires(rg([{ Name: 'r', Priority: 1, Statement: geo, VisibilityConfig: VIS('r') }]), RA);
  });

  test('statement-exactly-one / statement-nesting', () => {
    const EO = 'pf-wafv2-statement-exactly-one';
    fires(acl([rule('r', 1, bm({}, { UriPath: {}, QueryString: {} }))]), EO);
    fires(acl([rule('r', 1, bm({}, {}))]), EO);
    fires(acl([rule('r', 1, bm({}, { JsonBody: { MatchPattern: { All: {}, IncludedPaths: ['/a'] }, MatchScope: 'ALL', OversizeHandling: 'CONTINUE' } }))]), EO);
    fires(acl([rule('r', 1, bm({}, { Headers: { MatchPattern: {}, MatchScope: 'ALL', OversizeHandling: 'CONTINUE' } }))]), EO);
    fires(acl([rule('r', 1, bm({}, { Cookies: { MatchPattern: { IncludedCookies: ['a'], ExcludedCookies: ['b'] }, MatchScope: 'ALL', OversizeHandling: 'CONTINUE' } }))]), EO);
    fires(acl([rule('r', 1, rb({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ HTTPMethod: {}, UriPath: { TextTransformations: TT } }] }))]), EO);
    fires(acl([rule('r', 1, { NotStatement: { Statement: {} } })]), EO);
    silent(acl([rule('r', 1, { NotStatement: { Statement: geo } })]), EO);
    const NS = 'pf-wafv2-statement-nesting';
    fires(acl([rule('r', 1, { OrStatement: { Statements: [geo] } })]), NS);
    fires(acl([rule('r', 1, { AndStatement: { Statements: [geo, rb()] } })]), NS);
    fires(acl([mrule('r', 1, { NotStatement: { Statement: mrg() } })]), NS);
    fires(acl([rule('r', 1, rb({ ScopeDownStatement: rb() }))]), NS);
    fires(acl([mrule('r', 1, mrg({ ScopeDownStatement: { AndStatement: { Statements: [geo, { NotStatement: { Statement: rb() } }] } } }))]), NS);
    silent(acl([mrule('r', 1, mrg({ ScopeDownStatement: { AndStatement: { Statements: [geo, { NotStatement: { Statement: xss } }] } } }))]), NS);
  });

  test('rate-based-statement branches', () => {
    const RB = 'pf-wafv2-rate-based-statement';
    const one = (over: Obj) => acl([rule('r', 1, rb(over))]);
    fires(one({ AggregateKeyType: 'FORWARDED_IP' }), RB);
    fires(one({ AggregateKeyType: 'CONSTANT' }), RB);
    fires(one({ CustomKeys: [{ HTTPMethod: {} }] }), RB);
    fires(one({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [] }), RB);
    fires(one({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ IP: {} }] }), RB);
    fires(one({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ ForwardedIP: {} }, { HTTPMethod: {} }] }), RB);
    fires(one({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ HTTPMethod: {} }, { HTTPMethod: {} }] }), RB);
    fires(one({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ LabelNamespace: { Namespace: 'ns' } }] }), RB);
    silent(one({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ ForwardedIP: {} }, { HTTPMethod: {} }], ForwardedIPConfig: { HeaderName: 'X-Forwarded-For', FallbackBehavior: 'MATCH' } }), RB);
    silent(one({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ LabelNamespace: { Namespace: 'awswaf:managed:aws:bot-control:' } }, { Header: { Name: 'a', TextTransformations: TT } }, { Header: { Name: 'b', TextTransformations: TT } }] }), RB);
    silent(one({ AggregateKeyType: 'CONSTANT', ScopeDownStatement: geo }), RB);
    fires(acl(Array.from({ length: 11 }, (_, i) => rule(`r${i}`, i, rb()))), RB);
    silent(acl(Array.from({ length: 10 }, (_, i) => rule(`r${i}`, i, rb()))), RB);
    fires(rg(Array.from({ length: 5 }, (_, i) => rule(`r${i}`, i, rb()))), RB);
  });

  test('label-syntax branches', () => {
    const LB = 'pf-wafv2-label-syntax';
    const lbl = (...names: string[]) => acl([rule('r', 1, geo, { RuleLabels: names.map((n) => ({ Name: n })), Action: { Count: {} } })]);
    fires(lbl('awswaf'), LB);
    fires(lbl('ns:managed'), LB);
    fires(lbl('foo:'), LB);
    fires(lbl(':foo'), LB);
    fires(lbl('a::b'), LB);
    fires(lbl('a:b:c:d:e:f:g:h:name'), LB);
    silent(lbl('a:b:c:d:e:f:g:name'), LB);
    silent(lbl('x'.repeat(129)), LB); // a 129-character component deployed clean on 2026-12-05 (#463)
    fires(lbl('dup', 'dup'), LB);
    silent(lbl('header:encoding:utf8', 'header:user_agent:firefox'), LB);
    fires(acl([mrule('r', 1, mrg(), { RuleLabels: [{ Name: 'foo' }] })]), LB);
    const lm = (key: string, scope: string) => acl([rule('r', 1, { LabelMatchStatement: { Scope: scope, Key: key } })]);
    fires(lm('ns', 'NAMESPACE'), LB);
    fires(lm('ns:', 'LABEL'), LB);
    fires(lm('a::b', 'LABEL'), LB);
    silent(lm('awswaf:managed:aws:core-rule-set:', 'NAMESPACE'), LB);
    silent(lm('awswaf:managed:aws:core-rule-set:NoUserAgent_Header', 'LABEL'), LB);
  });

  test('metric-name-reserved / custom-response / custom-request-handling', () => {
    fires(acl([], { VisibilityConfig: VIS('Default_Action') }), 'pf-wafv2-metric-name-reserved');
    silent(acl([rule('r', 1, geo, { VisibilityConfig: VIS('All') })]), 'pf-wafv2-metric-name-reserved');
    const CR = 'pf-wafv2-custom-response';
    const blk = (cr: Obj, over: Obj = {}) => acl([rule('r', 1, geo, { Action: { Block: { CustomResponse: { ResponseCode: 403, ...cr } } } })], over);
    fires(blk({ ResponseHeaders: [{ Name: 'Content-Type', Value: 'text/plain' }] }), CR);
    fires(blk({ ResponseHeaders: [{ Name: 'x-a', Value: '1' }, { Name: 'X-A', Value: '2' }] }), CR);
    fires(blk({ ResponseHeaders: Array.from({ length: 11 }, (_, i) => ({ Name: `h${i}`, Value: 'v' })) }), CR);
    fires(acl([], { DefaultAction: { Block: { CustomResponse: { ResponseCode: 403, CustomResponseBodyKey: 'b0' } } } }), CR);
    fires(acl([], { CustomResponseBodies: Object.fromEntries(Array.from({ length: 51 }, (_, i) => [`b${i}`, { ContentType: 'TEXT_PLAIN', Content: 'x' }])) }), CR);
    fires(acl([], { CustomResponseBodies: { b0: { ContentType: 'TEXT_PLAIN', Content: 'x'.repeat(4097) } } }), CR);
    fires(acl([], { CustomResponseBodies: Object.fromEntries(Array.from({ length: 13 }, (_, i) => [`b${i}`, { ContentType: 'TEXT_PLAIN', Content: 'x'.repeat(4000) }])) }), CR);
    silent(blk({ CustomResponseBodyKey: 'b0', ResponseHeaders: [{ Name: 'x-a', Value: '1' }, { Name: 'x-b', Value: '2' }] }, { CustomResponseBodies: { b0: { ContentType: 'TEXT_PLAIN', Content: 'x'.repeat(4096) } } }), CR);
    fires(acl([mrule('r', 1, mrg({ RuleActionOverrides: [{ Name: 'NoUserAgent_HEADER', ActionToUse: { Block: { CustomResponse: { ResponseCode: 403, CustomResponseBodyKey: 'nope' } } } }] }))]), CR);
    const CH = 'pf-wafv2-custom-request-handling';
    const ins = (n: number) => ({ InsertHeaders: Array.from({ length: n }, (_, i) => ({ Name: `h${i}`, Value: 'v' })) });
    fires(acl([rule('r', 1, geo, { Action: { Count: { CustomRequestHandling: ins(11) } } })]), CH);
    fires(acl(Array.from({ length: 11 }, (_, i) => rule(`r${i}`, i, geo, { Action: { Count: { CustomRequestHandling: ins(10) } } }))), CH);
    silent(acl(Array.from({ length: 10 }, (_, i) => rule(`r${i}`, i, geo, { Action: { Count: { CustomRequestHandling: ins(10) } } }))), CH);
    fires(acl([], { DefaultAction: { Allow: { CustomRequestHandling: { InsertHeaders: [{ Name: 'a', Value: '1' }, { Name: 'A', Value: '2' }] } } } }), CH);
  });

  test('text-transformations / challenge-immunity-time / token-domains', () => {
    const TX = 'pf-wafv2-text-transformations';
    fires(acl([rule('r', 1, bm({ TextTransformations: Array.from({ length: 11 }, (_, i) => ({ Priority: i, Type: 'LOWERCASE' })) }))]), TX);
    fires(acl([rule('r', 1, bm({ PreParseTextTransformations: [{ Priority: 0, Type: 'URL_DECODE' }] }))]), TX);
    fires(acl([rule('r', 1, bm({ PreParseTextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }] }, { AllQueryArguments: {} }))]), TX);
    silent(acl([rule('r', 1, bm({ PreParseTextTransformations: [{ Priority: 0, Type: 'URL_DECODE' }, { Priority: 1, Type: 'REPLACE_SEMICOLONS_WITH_AMPERSANDS' }] }, { SingleQueryArgument: { Name: 'q' } }))]), TX);
    fires(acl([rule('r', 1, rb({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ UriPath: { TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }, { Priority: 0, Type: 'URL_DECODE' }] } }] }))]), TX);
    const CI = 'pf-wafv2-challenge-immunity-time';
    fires(acl([rule('r', 1, geo, { Action: { Challenge: {} }, ChallengeConfig: { ImmunityTimeProperty: { ImmunityTime: 299 } } })]), CI);
    silent(acl([rule('r', 1, geo, { Action: { Captcha: {} }, CaptchaConfig: { ImmunityTimeProperty: { ImmunityTime: 60 } } })]), CI);
    const TD = 'pf-wafv2-token-domains';
    fires(acl([], { TokenDomains: Array.from({ length: 11 }, (_, i) => `d${i}.example.com`) }), TD);
    fires(acl([], { TokenDomains: ['example'] }), TD);
    fires(acl([], { TokenDomains: ['com'] }), TD);
    fires(acl([], { TokenDomains: ['gov.au'] }), TD);
    fires(acl([], { TokenDomains: ['CO.UK'] }), TD);
    silent(acl([], { TokenDomains: ['example.co.uk', 'shop.example.com'] }), TD);
  });

  test('byte-match / regex-syntax', () => {
    const BM = 'pf-wafv2-byte-match';
    fires(acl([rule('r', 1, { ByteMatchStatement: { FieldToMatch: { UriPath: {} }, PositionalConstraint: 'CONTAINS', TextTransformations: TT } })]), BM);
    fires(acl([rule('r', 1, bm({ SearchString: 'x'.repeat(201) }))]), BM);
    // a whitespace-only search string deploys (#474)
    silent(acl([rule('r', 1, bm({ SearchString: '  ' }))]), BM);
    fires(acl([rule('r', 1, bm({ PositionalConstraint: 'CONTAINS_WORD', SearchString: 'bad-bot' }))]), BM);
    silent(acl([rule('r', 1, bm({ PositionalConstraint: 'CONTAINS_WORD', SearchString: 'BadBot_1' }))]), BM);
    silent(acl([rule('r', 1, { ByteMatchStatement: { FieldToMatch: { UriPath: {} }, PositionalConstraint: 'CONTAINS', SearchStringBase64: 'YmFk', TextTransformations: TT } })]), BM);
    const RX = 'pf-wafv2-regex-syntax';
    const re = (s: string) => acl([rule('r', 1, { RegexMatchStatement: { RegexString: s, FieldToMatch: { UriPath: {} }, TextTransformations: TT } })]);
    for (const bad of ['(?<=a)b', 'a(?!b)', 'a++', 'a*+', '(?>a)', '(a)?(?(1)b|c)', '(a(?R)?b)', 'a\\Kb', 'a\\Rb', 'a(*FAIL)', '(', 'a[b']) fires(re(bad), RX);
    for (const ok of ['\\++', '(?<n>a)b', '(?i)^/api/(v1|v2)/', '\\.(php|asp)$', '[a-z]{2,5}\\d+', 'a|b']) silent(re(ok), RX);
    const rps = (list: string[]) => ({ Resources: { X: { Type: 'AWS::WAFv2::RegexPatternSet', Properties: { Name: 'x', Scope: 'REGIONAL', RegularExpressionList: list } } } });
    fires(rps(Array.from({ length: 11 }, (_, i) => `a${i}+`)), RX);
    fires(rps(['(a)\\1']), RX);
    silent(rps(['^/admin', 'x{2}']), RX);
    fires(acl([mrule('r', 1, mrg({ Name: 'AWSManagedRulesATPRuleSet', ManagedRuleGroupConfigs: [atp({ LoginPath: '(?-i)/login', EnableRegexInPath: true })] }))]), RX);
    fires(acl([mrule('r', 1, mrg({ Name: 'AWSManagedRulesAntiDDoSRuleSet', ManagedRuleGroupConfigs: [{ AWSManagedRulesAntiDDoSRuleSet: { ClientSideActionConfig: { Challenge: { UsageOfAction: 'ENABLED', ExemptUriRegularExpressions: [{ RegexString: '(a)\\1' }] } } } }] }))]), RX);
  });

  test('ipset-addresses branches', () => {
    const IP = 'pf-wafv2-ipset-addresses';
    fires(ipset(['10.0.0.0/8'], 'IPV6'), IP);
    fires(ipset(['2001:db8::/32'], 'IPV4'), IP);
    fires(ipset(['0.0.0.0/0']), IP);
    fires(ipset(['::/0'], 'IPV6'), IP);
    fires(ipset(['10.0.0.1']), IP);
    fires(ipset(['10.0.0.0/33']), IP);
    fires(ipset(['300.1.1.1/32']), IP);
    fires(ipset(['::ffff:10.0.0.1/128'], 'IPV6'), IP);
    fires(ipset([' 10.0.0.0/8']), IP);
    fires(ipset(['2001:db8::/129'], 'IPV6'), IP);
    fires(ipset(['192.0.2.44/24']), IP);
    silent(ipset(['192.0.2.44/32', '10.0.0.0/8', '172.16.0.0/12', '192.168.128.0/17']), IP);
    silent(ipset(['2001:db8::/32', '2001:db8::1/128', '1111:0000:0000:0000:0000:0000:0000:0000/64'], 'IPV6'), IP);
  });

  test('managed-rule-group branches', () => {
    const MG = 'pf-wafv2-managed-rule-group';
    const m = (over: Obj) => acl([mrule('r', 1, mrg(over))]);
    fires(m({ Name: 'AWSManagedRulesFooRuleSet' }), MG);
    silent(m({ VendorName: 'F5', Name: 'anything' }), MG);
    fires(m({ Name: 'AWSManagedRulesACFPRuleSet' }), MG);
    fires(m({ ManagedRuleGroupConfigs: [atp()] }), MG);
    fires(m({ Name: 'AWSManagedRulesATPRuleSet', ManagedRuleGroupConfigs: [atp(), { AWSManagedRulesBotControlRuleSet: { InspectionLevel: 'COMMON' } }] }), MG);
    fires(m({ Name: 'AWSManagedRulesATPRuleSet', ManagedRuleGroupConfigs: [atp(), atp()] }), MG);
    fires(m({ ExcludedRules: [{ Name: 'NoUserAgent_HEADER' }], RuleActionOverrides: [{ Name: 'NoUserAgent_HEADER', ActionToUse: { Count: {} } }] }), MG);
    fires(m({ RuleActionOverrides: [{ Name: 'A', ActionToUse: { Count: {} } }, { Name: 'A', ActionToUse: { Block: {} } }] }), MG);
    fires(m({ Name: 'AWSManagedRulesAntiDDoSRuleSet', ManagedRuleGroupConfigs: [{ AWSManagedRulesAntiDDoSRuleSet: { ClientSideActionConfig: { Challenge: { UsageOfAction: 'ENABLED' } } } }] }), MG);
    fires(m({ Name: 'AWSManagedRulesAntiDDoSRuleSet', ManagedRuleGroupConfigs: [{ AWSManagedRulesAntiDDoSRuleSet: { ClientSideActionConfig: { Challenge: { UsageOfAction: 'ENABLED', ExemptUriRegularExpressions: Array.from({ length: 6 }, (_, i) => ({ RegexString: `/a${i}/` })) } } } }] }), MG);
    silent(m({ Name: 'AWSManagedRulesAntiDDoSRuleSet', ManagedRuleGroupConfigs: [{ AWSManagedRulesAntiDDoSRuleSet: { ClientSideActionConfig: { Challenge: { UsageOfAction: 'DISABLED' } } } }] }), MG);
    const cf = (ri: Obj) => ({ Resources: { W: webacl([mrule('r', 1, mrg({ Name: 'AWSManagedRulesATPRuleSet', ManagedRuleGroupConfigs: [atp({ ResponseInspection: ri })] }))], {}, 'CLOUDFRONT') } });
    fires(cf({ StatusCode: { SuccessCodes: [200], FailureCodes: [401] }, Header: { Name: 'x', SuccessValues: ['ok'], FailureValues: ['ng'] } }), MG, 'us-east-1');
    fires(cf({ StatusCode: { SuccessCodes: [200, 201], FailureCodes: [401, 200] } }), MG, 'us-east-1');
    silent(cf({ StatusCode: { SuccessCodes: [200], FailureCodes: [401, 403] } }), MG, 'us-east-1');
    silent(m({ Name: 'AWSManagedRulesBotControlRuleSet', ManagedRuleGroupConfigs: [{ AWSManagedRulesBotControlRuleSet: { InspectionLevel: 'TARGETED', EnableMachineLearning: false } }], ExcludedRules: [{ Name: 'A' }], RuleActionOverrides: [{ Name: 'B', ActionToUse: { Count: {} } }] }), MG);
  });

  test('capacity: bounds and the WCU estimate against CheckCapacity samples (2026-09-05)', () => {
    const CAP = 'pf-wafv2-capacity';
    fires(rg([], { Capacity: 0 }), CAP);
    fires(rg([], { Capacity: 5001 }), CAP);
    const ipRef = { IPSetReferenceStatement: { Arn: ipArn() } };
    const rxRef = (field: Obj, tt = TT) => ({ RegexPatternSetReferenceStatement: { Arn: `arn:aws:wafv2:${R}:${ACCT}:regional/regexpatternset/x/11111111-2222-3333-4444-555555555555`, FieldToMatch: field, TextTransformations: tt } });
    const json = { JsonBody: { MatchPattern: { All: {} }, MatchScope: 'ALL', OversizeHandling: 'CONTINUE' } };
    const samples: [unknown[], number][] = [
      [[rule('x', 1, bm({ PositionalConstraint: 'EXACTLY' }))], 2],
      [[rule('x', 1, bm())], 10],
      [[rule('x', 1, bm({ TextTransformations: LOWER }))], 20],
      [[rule('x', 1, { IPSetReferenceStatement: { Arn: ipArn(), IPSetForwardedIPConfig: { HeaderName: 'X-Forwarded-For', FallbackBehavior: 'MATCH', Position: 'ANY' } } })], 5],
      [[rule('x', 1, ipRef)], 1],
      [[rule('x', 1, rb())], 2],
      [[rule('x', 1, rb({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ HTTPMethod: {} }, { UriPath: { TextTransformations: TT } }], ScopeDownStatement: geo }))], 63],
      [[rule('x', 1, rb({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ UriPath: { TextTransformations: LOWER } }] }))], 32],
      [[rule('x', 1, geo, { RuleLabels: Array.from({ length: 6 }, (_, i) => ({ Name: `l${i}` })) })], 3],
      [[rule('x', 1, geo, { RuleLabels: [{ Name: 'l0' }] }), rule('y', 2, geo, { RuleLabels: [{ Name: 'l1' }] })], 3],
      [[rule('x', 1, { SqliMatchStatement: { FieldToMatch: { UriPath: {} }, TextTransformations: TT, SensitivityLevel: 'HIGH' } })], 30],
      [[rule('x', 1, { SqliMatchStatement: { FieldToMatch: { UriPath: {} }, TextTransformations: TT } })], 20],
      [[rule('x', 1, rxRef({ AllQueryArguments: {} }, LOWER))], 45],
      [[rule('x', 1, { AndStatement: { Statements: [geo, xss] } })], 41],
      [[rule('x', 1, { NotStatement: { Statement: xss } })], 40],
      [[rule('x', 1, { LabelMatchStatement: { Scope: 'LABEL', Key: 'foo' } })], 1],
      [[rule('x', 1, { AsnMatchStatement: { AsnList: [1] } })], 1],
      [[rule('x', 1, { SizeConstraintStatement: { FieldToMatch: json, ComparisonOperator: 'GT', Size: 1, TextTransformations: LOWER } })], 12],
      [[rule('x', 1, { RegexMatchStatement: { RegexString: 'a', FieldToMatch: { UriPath: {} }, TextTransformations: TT } })], 3],
      [[rule('x', 1, { RegexMatchStatement: { RegexString: 'a', FieldToMatch: json, TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }, { Priority: 1, Type: 'URL_DECODE' }] } })], 26],
      [[rule('x', 1, { XssMatchStatement: { FieldToMatch: { Body: {} }, TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }, { Priority: 1, Type: 'URL_DECODE' }, { Priority: 2, Type: 'HTML_ENTITY_DECODE' }] } })], 70],
      [[rule('x', 1, bm({ PositionalConstraint: 'EXACTLY' }, { AllQueryArguments: {} }))], 12],
      [[rule('a', 1, geo), rule('b', 2, xss)], 41],
      [[rule('a', 1, bm({ PositionalConstraint: 'EXACTLY', TextTransformations: LOWER })), rule('b', 2, bm({ PositionalConstraint: 'EXACTLY', SearchString: 'other', TextTransformations: LOWER }))], 14],
      [[rule('x', 1, bm({ PositionalConstraint: 'EXACTLY', TextTransformations: [{ Priority: 0, Type: 'NONE' }, { Priority: 1, Type: 'NONE' }] }))], 2],
      [[rule('x', 1, { AndStatement: { Statements: [{ XssMatchStatement: { FieldToMatch: { UriPath: {} }, TextTransformations: LOWER } }, { SqliMatchStatement: { FieldToMatch: { UriPath: {} }, TextTransformations: LOWER } }] } })], 70],
      [[mrule('x', 1, mrg())], 700],
    ];
    for (const [rules, wcu] of samples) {
      const fired = (cap: number) => ids(diagnoseTemplate(rg(rules, { Capacity: cap }), R)).includes(CAP);
      expect({ rules, at: wcu - 1, fired: fired(wcu - 1) }).toEqual({ rules, at: wcu - 1, fired: true });
      expect({ rules, at: wcu, fired: fired(wcu) }).toEqual({ rules, at: wcu, fired: false });
    }
    // in-template rule group reference costs the group's Capacity; a web ACL is capped at 5,000
    const G = rg([rule('g', 1, geo)], { Capacity: 4990 }).Resources.G;
    fires(acl([mrule('r', 1, { RuleGroupReferenceStatement: { Arn: ga('G') } }), rule('x', 2, xss)], {}, { G }), CAP);
    silent(acl([mrule('r', 1, { RuleGroupReferenceStatement: { Arn: ga('G') } }), rule('x', 2, geo)], {}, { G }), CAP);
    fires(acl(Array.from({ length: 8 }, (_, i) => mrule(`r${i}`, i, mrg()))), CAP);
    silent(acl(Array.from({ length: 7 }, (_, i) => mrule(`r${i}`, i, mrg()))), CAP);
  });

  test('data-protection / statement-limits', () => {
    const DP = 'pf-wafv2-data-protection';
    const dp = (list: unknown[]) => acl([], { DataProtectionConfig: { DataProtections: list } });
    fires(dp([{ Field: { FieldType: 'BODY', FieldKeys: ['a'] }, Action: 'HASH' }]), DP);
    fires(dp([{ Field: { FieldType: 'SINGLE_COOKIE', FieldKeys: [] }, Action: 'HASH' }]), DP);
    fires(dp([{ Field: { FieldType: 'BODY' }, Action: 'HASH' }, { Field: { FieldType: 'BODY' }, Action: 'SUBSTITUTION' }]), DP);
    silent(dp([{ Field: { FieldType: 'QUERY_STRING' }, Action: 'HASH' }, { Field: { FieldType: 'SINGLE_QUERY_ARGUMENT', FieldKeys: ['token'] }, Action: 'SUBSTITUTION' }]), DP);
    const SL = 'pf-wafv2-statement-limits';
    fires(acl([rule('r', 1, bm({}, { SingleQueryArgument: { Name: 'a'.repeat(31) } }))]), SL);
    fires(acl([rule('r', 1, rb({ AggregateKeyType: 'CUSTOM_KEYS', CustomKeys: [{ QueryArgument: { Name: 'a'.repeat(31), TextTransformations: TT } }] }))]), SL);
    const I = { Type: 'AWS::WAFv2::IPSet', Properties: { Name: 'i', Scope: 'REGIONAL', IPAddressVersion: 'IPV4', Addresses: ['10.0.0.0/8'] } };
    fires(acl(Array.from({ length: 51 }, (_, i) => rule(`r${i}`, i, { IPSetReferenceStatement: { Arn: ga('I') } })), {}, { I }), SL);
    silent(acl(Array.from({ length: 50 }, (_, i) => rule(`r${i}`, i, { IPSetReferenceStatement: { Arn: ga('I') } })), {}, { I }), SL);
    fires(acl([rule('r', 1, bm({}, { Headers: { MatchPattern: { IncludedHeaders: ['a', 'a'] }, MatchScope: 'ALL', OversizeHandling: 'CONTINUE' } }))]), SL);
    silent(acl([rule('r', 1, bm({}, { Cookies: { MatchPattern: { ExcludedCookies: ['a', 'b'] }, MatchScope: 'ALL', OversizeHandling: 'CONTINUE' } }))]), SL);
  });
});

describe('ecr / efs rules', () => {
  const R = 'ap-northeast-1';
  const ACCT = '123456789012';
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const fires = (tpl: unknown, id: string, region = R) => expect(ids(diagnoseTemplate(tpl, region))).toContain(id);
  const silent = (tpl: unknown, id: string, region = R) => expect(ids(diagnoseTemplate(tpl, region))).not.toContain(id);
  type Obj = Record<string, unknown>;

  // --- ECR ------------------------------------------------------------------
  const repo = (props: Obj, extra: Obj = {}) => ({ Resources: { Repo: { Type: 'AWS::ECR::Repository', Properties: { RepositoryName: 'cdkpf', ...props } }, ...extra } });
  const rct = (props: Obj) => ({ Resources: { Tpl: { Type: 'AWS::ECR::RepositoryCreationTemplate', Properties: { Prefix: 'cdkpf', AppliedFor: ['CREATE_ON_PUSH'], ...props } } } });
  const lrule = (o: Obj = {}) => ({
    rulePriority: 1,
    description: 'inline test rule',
    selection: { tagStatus: 'untagged', countType: 'sinceImagePushed', countUnit: 'days', countNumber: 14 },
    action: { type: 'expire' },
    ...o,
  });
  const pol = (...rules: Obj[]) => JSON.stringify({ rules });
  const lp = (text: string) => repo({ LifecyclePolicy: { LifecyclePolicyText: text } });
  const key = (region: string, acct = ACCT) => `arn:aws:kms:${region}:${acct}:key/11111111-2222-3333-4444-555555555555`;
  const ptc = (props: Obj) => ({ Resources: { Rule: { Type: 'AWS::ECR::PullThroughCacheRule', Properties: { EcrRepositoryPrefix: 'cdkpf', ...props } } } });
  const secret = (region: string, acct = ACCT) => `arn:aws:secretsmanager:${region}:${acct}:secret:ecr-pullthroughcache/x-AbCdEf`;

  test('encryption-configuration: AES256 key, region binding', () => {
    const ID = 'pf-ecr-encryption-configuration';
    fires(repo({ EncryptionConfiguration: { EncryptionType: 'KMS', KmsKey: key('us-west-2') } }), ID);
    fires(rct({ EncryptionConfiguration: { EncryptionType: 'AES256', KmsKey: key(R) } }), ID);
    silent(repo({ EncryptionConfiguration: { EncryptionType: 'KMS', KmsKey: key(R) } }), ID);
    silent(repo({ EncryptionConfiguration: { EncryptionType: 'AES256' } }), ID);
    silent(repo({ EncryptionConfiguration: { EncryptionType: 'KMS', KmsKey: 'alias/my-key' } }), ID);
  });

  test('image-tag-mutability-filters: both directions', () => {
    const ID = 'pf-ecr-image-tag-mutability-filters';
    const f = [{ ImageTagMutabilityExclusionFilterType: 'WILDCARD', ImageTagMutabilityExclusionFilterValue: 'dev*' }];
    fires(repo({ ImageTagMutability: 'MUTABLE_WITH_EXCLUSION' }), ID);
    fires(rct({ ImageTagMutability: 'MUTABLE', ImageTagMutabilityExclusionFilters: f }), ID);
    silent(repo({ ImageTagMutability: 'MUTABLE' }), ID);
    silent(repo({ ImageTagMutability: 'MUTABLE_WITH_EXCLUSION', ImageTagMutabilityExclusionFilters: f }), ID);
  });

  test('lifecycle-policy-syntax: parse, rules array, required and unknown keys', () => {
    const ID = 'pf-ecr-lifecycle-policy-syntax';
    fires(lp('not json at all, but long enough to clear the hundred character minimum of LifecyclePolicyText ....'), ID);
    fires(lp(JSON.stringify({ padding: 'x'.repeat(100) })), ID);
    fires(lp(pol(...Array.from({ length: 51 }, (_, i) => lrule({ rulePriority: i + 1 })))), ID);
    fires(lp(pol(lrule({ bogus: 1 }))), ID);
    fires(lp(pol(lrule({ selection: { tagStatus: 'any', countType: 'imageCountMoreThan', countNumber: 1, bogus: 'x' } }))), ID);
    fires(lp(pol(lrule({ selection: { tagStatus: 'any', countNumber: 1 } }))), ID);
    fires(rct({ LifecyclePolicy: pol(lrule({ bogus: 1 })) }), ID);
    silent(lp(pol(lrule())), ID);
  });

  test('lifecycle-rule-priority: duplicates, zero, any-rule ordering', () => {
    const ID = 'pf-ecr-lifecycle-rule-priority';
    const any = (p: number) => lrule({ rulePriority: p, selection: { tagStatus: 'any', countType: 'imageCountMoreThan', countNumber: 10 } });
    fires(lp(pol(any(1), lrule({ rulePriority: 2 }))), ID);
    fires(lp(pol(lrule({ rulePriority: 0 }))), ID);
    fires(lp(pol(any(1), any(2))), ID);
    silent(lp(pol(lrule({ rulePriority: 1 }), any(2))), ID);
  });

  test('lifecycle-tag-status: list pairing and wildcard budget', () => {
    const ID = 'pf-ecr-lifecycle-tag-status';
    const sel = (o: Obj) => lp(pol(lrule({ selection: { countType: 'imageCountMoreThan', countNumber: 10, ...o } })));
    fires(sel({ tagStatus: 'untagged', tagPrefixList: ['prod'] }), ID);
    fires(sel({ tagStatus: 'tagged', tagPrefixList: ['prod'], tagPatternList: ['prod*'] }), ID);
    fires(sel({ tagStatus: 'tagged', tagPatternList: ['a*b*c*d*e*'] }), ID);
    fires(sel({ tagStatus: 'TAGGED' }), ID);
    silent(sel({ tagStatus: 'tagged', tagPatternList: ['a*b*c*d*'] }), ID);
    silent(sel({ tagStatus: 'any' }), ID);
  });

  test('lifecycle-count: count type, unit, number and storage class', () => {
    const ID = 'pf-ecr-lifecycle-count';
    const sel = (o: Obj) => lp(pol(lrule({ selection: { tagStatus: 'any', ...o } })));
    fires(sel({ countType: 'sinceImagePushed', countNumber: 10 }), ID);
    fires(sel({ countType: 'sinceImagePushed', countUnit: 'hours', countNumber: 10 }), ID);
    fires(sel({ countType: 'imageCountMoreThan', countNumber: 0 }), ID);
    fires(sel({ countType: 'imageCountMoreThan', countNumber: 10, storageClass: 'archive' }), ID);
    fires(sel({ countType: 'sinceLastPull', countNumber: 10 }), ID);
    silent(sel({ countType: 'imageCountMoreThan', countNumber: 10 }), ID);
    fires(sel({ countType: 'sinceImageTransitioned', countUnit: 'days', countNumber: 89, storageClass: 'archive' }), ID);
    silent(sel({ countType: 'sinceImageTransitioned', countUnit: 'days', countNumber: 90, storageClass: 'archive' }), ID);
  });

  test('lifecycle-action: type and target storage class', () => {
    const ID = 'pf-ecr-lifecycle-action';
    fires(lp(pol(lrule({ action: { type: 'delete' } }))), ID);
    fires(lp(pol(lrule({ action: { type: 'transition', targetStorageClass: 'standard' } }))), ID);
    silent(lp(pol(lrule({ action: { type: 'transition', targetStorageClass: 'archive' } }))), ID);
    silent(lp(pol(lrule())), ID);
  });

  test('replication-destination: self registry and partition', () => {
    const ID = 'pf-ecr-replication-destination';
    const repl = (dests: Obj[]) => ({ Resources: { Repl: { Type: 'AWS::ECR::ReplicationConfiguration', Properties: { ReplicationConfiguration: { Rules: [{ Destinations: dests }] } } } } });
    fires(repl([{ Region: R, RegistryId: ACCT }]), ID);
    fires(repl([{ Region: 'us-gov-west-1', RegistryId: ACCT }]), ID);
    silent(repl([{ Region: 'us-west-2', RegistryId: ACCT }]), ID);
    silent(repl([{ Region: R, RegistryId: '999999999999' }]), ID);
  });

  test('registry-scanning-configuration: BASIC frequency and duplicates', () => {
    const ID = 'pf-ecr-registry-scanning-configuration';
    const scan = (type: string, freqs: string[]) => ({ Resources: { S: { Type: 'AWS::ECR::RegistryScanningConfiguration', Properties: { ScanType: type, Rules: freqs.map((f) => ({ ScanFrequency: f, RepositoryFilters: [{ Filter: '*', FilterType: 'WILDCARD' }] })) } } } });
    fires(scan('BASIC', ['CONTINUOUS_SCAN']), ID);
    fires(scan('ENHANCED', ['SCAN_ON_PUSH', 'SCAN_ON_PUSH']), ID);
    silent(scan('ENHANCED', ['SCAN_ON_PUSH', 'CONTINUOUS_SCAN']), ID);
    silent(scan('BASIC', ['SCAN_ON_PUSH']), ID);
  });

  test('pull-through-cache-url: endpoint table and self registry', () => {
    const ID = 'pf-ecr-pull-through-cache-url';
    fires(ptc({ UpstreamRegistryUrl: 'registry.example.com' }), ID);
    fires(ptc({ UpstreamRegistryUrl: 'Registry-1.Docker.IO' }), ID);
    fires(ptc({ UpstreamRegistryUrl: `${ACCT}.dkr.ecr.${R}.amazonaws.com` }), ID);
    silent(ptc({ UpstreamRegistryUrl: 'cdkpf.azurecr.io', CredentialArn: secret(R) }), ID);
    silent(ptc({ UpstreamRegistryUrl: `${ACCT}.dkr.ecr.us-west-2.amazonaws.com` }), ID);
    silent(ptc({ UpstreamRegistryUrl: 'public.ecr.aws' }), ID);
  });

  test('pull-through-cache-credential: auth classes and secret location', () => {
    const ID = 'pf-ecr-pull-through-cache-credential';
    fires(ptc({ UpstreamRegistryUrl: 'cdkpf.azurecr.io' }), ID);
    fires(ptc({ UpstreamRegistryUrl: 'quay.io', CredentialArn: secret(R) }), ID);
    fires(ptc({ UpstreamRegistryUrl: 'registry-1.docker.io', CredentialArn: secret(R), CustomRoleArn: `arn:aws:iam::${ACCT}:role/r` }), ID);
    fires(ptc({ UpstreamRegistryUrl: 'registry-1.docker.io', CredentialArn: secret('us-west-2') }), ID);
    fires(ptc({ UpstreamRegistryUrl: 'registry-1.docker.io', CredentialArn: secret(R, '999999999999') }), ID);
    silent(ptc({ UpstreamRegistryUrl: 'registry.k8s.io' }), ID);
    silent(ptc({ UpstreamRegistryUrl: `${ACCT}.dkr.ecr.us-west-2.amazonaws.com`, CustomRoleArn: `arn:aws:iam::${ACCT}:role/r` }), ID);
  });

  test('pull-through-cache-registry-match: only the authenticated endpoints', () => {
    const ID = 'pf-ecr-pull-through-cache-registry-match';
    fires(ptc({ UpstreamRegistry: 'docker-hub', UpstreamRegistryUrl: 'ghcr.io', CredentialArn: secret(R) }), ID);
    fires(ptc({ UpstreamRegistry: 'k8s', UpstreamRegistryUrl: 'cdkpf.azurecr.io', CredentialArn: secret(R) }), ID);
    silent(ptc({ UpstreamRegistry: 'k8s', UpstreamRegistryUrl: 'quay.io' }), ID);
    silent(ptc({ UpstreamRegistry: 'github-container-registry', UpstreamRegistryUrl: 'ghcr.io', CredentialArn: secret(R) }), ID);
  });

  test('repository-creation-template-applied-for and signing profile region', () => {
    fires(rct({ AppliedFor: ['CREATE_ON_PULL'] }), 'pf-ecr-repository-creation-template-applied-for');
    silent(rct({ AppliedFor: ['CREATE_ON_PUSH', 'REPLICATION'] }), 'pf-ecr-repository-creation-template-applied-for');
    const sign = (arn: string) => ({ Resources: { S: { Type: 'AWS::ECR::SigningConfiguration', Properties: { Rules: [{ SigningProfileArn: arn }] } } } });
    fires(sign(`arn:aws:signer:us-west-2:${ACCT}:/signing-profiles/p`), 'pf-ecr-signing-profile-region');
    silent(sign(`arn:aws:signer:${R}:${ACCT}:/signing-profiles/p`), 'pf-ecr-signing-profile-region');
  });

  // --- EFS ------------------------------------------------------------------
  const efs = (props: Obj, extra: Obj = {}) => ({ Resources: { FS: { Type: 'AWS::EFS::FileSystem', Properties: props }, ...extra } });

  test('kms-key, throughput and performance mode pairs', () => {
    fires(efs({ Encrypted: true, KmsKeyId: key('us-west-2') }), 'pf-efs-kms-key');
    silent(efs({ Encrypted: true, KmsKeyId: key(R) }), 'pf-efs-kms-key');
    silent(efs({ Encrypted: true }), 'pf-efs-kms-key');
    fires(efs({ KmsKeyId: key(R) }), 'pf-efs-kms-key');
    fires(efs({ ThroughputMode: 'elastic', ProvisionedThroughputInMibps: 10 }), 'pf-efs-throughput-mode');
    fires(efs({ ProvisionedThroughputInMibps: 10 }), 'pf-efs-throughput-mode');
    fires(efs({ ThroughputMode: 'provisioned', ProvisionedThroughputInMibps: 4000 }), 'pf-efs-throughput-mode');
    silent(efs({ ThroughputMode: 'provisioned', ProvisionedThroughputInMibps: 100 }), 'pf-efs-throughput-mode');
    fires(efs({ PerformanceMode: 'maxIO', ThroughputMode: 'elastic' }), 'pf-efs-performance-mode');
    silent(efs({ PerformanceMode: 'maxIO', ThroughputMode: 'bursting' }), 'pf-efs-performance-mode');
    fires(efs({ AvailabilityZoneName: 'us-west-2a' }), 'pf-efs-availability-zone-region');
    silent(efs({ AvailabilityZoneName: `${R}c` }), 'pf-efs-availability-zone-region');
  });

  test('lifecycle-policy: single transition, ordering and throughput mode', () => {
    const ID = 'pf-efs-lifecycle-policy';
    fires(efs({ ThroughputMode: 'elastic', LifecyclePolicies: [{ TransitionToIA: 'AFTER_30_DAYS', TransitionToArchive: 'AFTER_90_DAYS' }] }), ID);
    fires(efs({ ThroughputMode: 'elastic', LifecyclePolicies: [{ TransitionToIA: 'AFTER_30_DAYS' }, { TransitionToIA: 'AFTER_60_DAYS' }] }), ID);
    fires(efs({ ThroughputMode: 'elastic', LifecyclePolicies: [{ TransitionToIA: 'AFTER_90_DAYS' }, { TransitionToArchive: 'AFTER_90_DAYS' }] }), ID);
    fires(efs({ LifecyclePolicies: [{ TransitionToIA: 'AFTER_30_DAYS' }, { TransitionToArchive: 'AFTER_90_DAYS' }] }), ID);
    fires(efs({ ThroughputMode: 'bursting', LifecyclePolicies: [{ TransitionToArchive: 'AFTER_90_DAYS' }] }), ID);
    // provisioned throughput does not support Archive either (measured 2026-12-11, us-east-1)
    fires(efs({ ThroughputMode: 'provisioned', ProvisionedThroughputInMibps: 100, LifecyclePolicies: [{ TransitionToIA: 'AFTER_30_DAYS' }, { TransitionToArchive: 'AFTER_90_DAYS' }] }), ID);
    fires(efs({ ThroughputMode: 'elastic', LifecyclePolicies: [{ TransitionToIA: 'AFTER_30_DAYS' }, {}] }), ID);
    silent(efs({ ThroughputMode: 'elastic', LifecyclePolicies: [{ TransitionToArchive: 'AFTER_90_DAYS' }] }), ID);
    silent(efs({ LifecyclePolicies: [{ TransitionToIA: 'AFTER_30_DAYS' }, { TransitionToPrimaryStorageClass: 'AFTER_1_ACCESS' }] }), ID);
  });

  test('replication-destination and file system policy', () => {
    const dest = (d: Obj) => efs({ ReplicationConfiguration: { Destinations: [d] } });
    fires(dest({ Region: 'us-west-2', AvailabilityZoneName: 'us-east-1a' }), 'pf-efs-replication-destination');
    fires(dest({ Region: 'us-west-2', KmsKeyId: key(R) }), 'pf-efs-replication-destination');
    silent(dest({ Region: 'us-west-2', AvailabilityZoneName: 'us-west-2b', KmsKeyId: key('us-west-2') }), 'pf-efs-replication-destination');
    const pol2 = (stmt: Obj, over: Obj = {}) => efs({ FileSystemPolicy: { Version: '2012-10-17', Statement: [stmt] }, ...over });
    const deny = { Effect: 'Deny', Principal: '*', Action: 'elasticfilesystem:PutFileSystemPolicy', Resource: '*' };
    fires(pol2({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${ACCT}:root` }, Action: 'elasticfilesystem:ClientMount', Resource: `arn:aws:elasticfilesystem:${R}:${ACCT}:file-system/fs-0123456789abcdef0` }), 'pf-efs-file-system-policy');
    fires(pol2(deny), 'pf-efs-file-system-policy');
    silent(pol2(deny, { BypassPolicyLockoutSafetyCheck: true }), 'pf-efs-file-system-policy');
    silent(pol2({ Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${ACCT}:root` }, Action: 'elasticfilesystem:ClientMount', Resource: '*' }), 'pf-efs-file-system-policy');
    fires(efs({ FileSystemPolicy: {} }), 'pf-efs-file-system-policy');
    fires(efs({ FileSystemPolicy: { Version: '2012-10-17', Statement: [] } }), 'pf-efs-file-system-policy');
    silent(efs({ FileSystemPolicy: { Version: '2012-10-17', Statement: { 'Fn::If': ['C', [], [deny]] } } }), 'pf-efs-file-system-policy');
  });

  test('mode-case: PerformanceMode and ThroughputMode are case-sensitive', () => {
    const ID = 'pf-efs-mode-case';
    fires(efs({ ThroughputMode: 'Elastic' }), ID);
    fires(efs({ PerformanceMode: 'GENERAL_PURPOSE' }), ID);
    fires(efs({ PerformanceMode: 'MaxIO' }), ID);
    silent(efs({ PerformanceMode: 'generalPurpose', ThroughputMode: 'elastic' }), ID);
    silent(efs({ ThroughputMode: 'turbo' }), ID);
  });

  test('mount target: zones, network and addresses', () => {
    const net = (extra: Obj, fsProps: Obj = {}) => ({
      Resources: {
        FS: { Type: 'AWS::EFS::FileSystem', Properties: fsProps },
        VPC: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        SubA: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'VPC' }, CidrBlock: '10.0.1.0/24', AvailabilityZone: `${R}a` } },
        SubB: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'VPC' }, CidrBlock: '10.0.2.0/23', AvailabilityZone: `${R}c` } },
        SG: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'x', VpcId: { Ref: 'VPC' } } },
        ...extra,
      },
    });
    const mt = (sub: string, props: Obj = {}) => ({ Type: 'AWS::EFS::MountTarget', Properties: { FileSystemId: { Ref: 'FS' }, SubnetId: { Ref: sub }, SecurityGroups: [{ Ref: 'SG' }], ...props } });
    fires(net({ MT: mt('SubB') }, { AvailabilityZoneName: `${R}a` }), 'pf-efs-mount-target-availability-zone');
    silent(net({ MT1: mt('SubA'), MT2: mt('SubB') }), 'pf-efs-mount-target-availability-zone');
    silent(net({ MT: mt('SubA') }, { AvailabilityZoneName: `${R}a` }), 'pf-efs-mount-target-availability-zone');
    fires(net({
      VPC2: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.1.0.0/16' } },
      SG2: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'y', VpcId: { Ref: 'VPC2' } } },
      MT: mt('SubA', { SecurityGroups: [{ Ref: 'SG2' }] }),
    }), 'pf-efs-mount-target-network');
    fires(net({
      VPC2: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.1.0.0/16' } },
      Sub2: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'VPC2' }, CidrBlock: '10.1.1.0/24', AvailabilityZone: `${R}c` } },
      SG2: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'y', VpcId: { Ref: 'VPC2' } } },
      MT1: mt('SubA'),
      MT2: mt('Sub2', { SecurityGroups: [{ Ref: 'SG2' }] }),
    }), 'pf-efs-mount-target-network');
    silent(net({ MT1: mt('SubA'), MT2: mt('SubB') }), 'pf-efs-mount-target-network');
    fires(net({ MT: mt('SubA', { IpAddress: '10.0.9.5' }) }), 'pf-efs-mount-target-ip-address');
    fires(net({ MT: mt('SubA', { Ipv6Address: '2001:db8::1' }) }), 'pf-efs-mount-target-ip-address');
    fires(net({ MT: mt('SubA', { IpAddressType: 'IPV6_ONLY', IpAddress: '10.0.1.5' }) }), 'pf-efs-mount-target-ip-address');
    fires(net({ MT: mt('SubA', { IpAddressType: 'IPV6_ONLY' }) }), 'pf-efs-mount-target-ip-address');
    silent(net({ MT: mt('SubA', { IpAddress: '10.0.1.5' }) }), 'pf-efs-mount-target-ip-address');
    silent(net({ MT: mt('SubB', { IpAddress: '10.0.3.5' }) }), 'pf-efs-mount-target-ip-address');
    // the first four and the last address of the subnet are reserved (measured 2026-12-11, us-east-1)
    fires(net({ MT: mt('SubA', { IpAddress: '10.0.1.0' }) }), 'pf-efs-mount-target-ip-address');
    fires(net({ MT: mt('SubA', { IpAddress: '10.0.1.3' }) }), 'pf-efs-mount-target-ip-address');
    fires(net({ MT: mt('SubA', { IpAddress: '10.0.1.255' }) }), 'pf-efs-mount-target-ip-address');
    fires(net({ MT: mt('SubB', { IpAddress: '10.0.3.255' }) }), 'pf-efs-mount-target-ip-address');
    silent(net({ MT: mt('SubA', { IpAddress: '10.0.1.4' }) }), 'pf-efs-mount-target-ip-address');
    silent(net({ MT: mt('SubB', { IpAddress: '10.0.2.255' }) }), 'pf-efs-mount-target-ip-address');
    fires(net({ MT: mt('SubA', { IpAddressType: 'DUAL_STACK' }) }), 'pf-efs-mount-target-ip-address');
  });

  test('file system reference region', () => {
    const ap = (props: Obj, extra: Obj = {}) => ({ Resources: { AP: { Type: 'AWS::EFS::AccessPoint', Properties: props }, ...extra } });
    const arn = (region: string) => `arn:aws:elasticfilesystem:${region}:${ACCT}:file-system/fs-0123456789abcdef0`;
    fires(ap({ FileSystemId: arn('us-west-2') }), 'pf-efs-file-system-reference-region');
    silent(ap({ FileSystemId: arn(R) }), 'pf-efs-file-system-reference-region');
    silent(ap({ FileSystemId: 'fs-0123456789abcdef0' }), 'pf-efs-file-system-reference-region');
  });
});

describe('elasticache / memorydb rules', () => {
  const R = 'ap-northeast-1';
  const ACCT = '123456789012';
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const fires = (tpl: unknown, id: string, region = R) => expect(ids(diagnoseTemplate(tpl, region))).toContain(id);
  const silent = (tpl: unknown, id: string, region = R) => expect(ids(diagnoseTemplate(tpl, region))).not.toContain(id);
  type Obj = Record<string, unknown>;

  const rg = (props: Obj) => ({ Resources: { RG: { Type: 'AWS::ElastiCache::ReplicationGroup', Properties: { ReplicationGroupId: 'cdkpf', ReplicationGroupDescription: 'x', CacheNodeType: 'cache.t4g.micro', Engine: 'redis', NumCacheClusters: 1, ...props } } } });
  const cc = (props: Obj) => ({ Resources: { CC: { Type: 'AWS::ElastiCache::CacheCluster', Properties: { ClusterName: 'cdkpf', CacheNodeType: 'cache.t4g.micro', Engine: 'memcached', NumCacheNodes: 1, ...props } } } });
  const mdb = (props: Obj) => ({ Resources: { C: { Type: 'AWS::MemoryDB::Cluster', Properties: { ClusterName: 'cdkpf', NodeType: 'db.t4g.small', ACLName: 'open-access', ...props } } } });
  const user = (props: Obj, extra: Obj = {}) => ({ Resources: { U: { Type: 'AWS::ElastiCache::User', Properties: { Engine: 'redis', UserId: 'cdkpf-u', UserName: 'cdkpfu', ...props } }, ...extra } });

  test('maintenance window: format and duration, both services', () => {
    fires(cc({ PreferredMaintenanceWindow: 'sunday:23:00-mon:01:30' }), 'pf-elasticache-maintenance-window');
    fires(cc({ PreferredMaintenanceWindow: 'sun:23:00-sun:23:59' }), 'pf-elasticache-maintenance-window');
    fires(rg({ PreferredMaintenanceWindow: 'sun:25:00-mon:01:30' }), 'pf-elasticache-maintenance-window');
    silent(cc({ PreferredMaintenanceWindow: 'sun:23:00-mon:00:00' }), 'pf-elasticache-maintenance-window');
    silent(cc({ PreferredMaintenanceWindow: { Ref: 'AWS::NoValue' } }), 'pf-elasticache-maintenance-window');
    fires(mdb({ MaintenanceWindow: 'sun:23:00-sun:23:30' }), 'pf-memorydb-maintenance-window');
    silent(mdb({ MaintenanceWindow: 'sat:03:00-sat:05:00' }), 'pf-memorydb-maintenance-window');
  });

  test('snapshot window: format and overlap with the maintenance window', () => {
    fires(cc({ SnapshotWindow: '5am-9am' }), 'pf-elasticache-snapshot-window');
    fires(rg({ PreferredMaintenanceWindow: 'sun:05:00-sun:07:00', SnapshotWindow: '06:00-08:00' }), 'pf-elasticache-snapshot-window');
    fires(rg({ PreferredMaintenanceWindow: 'sun:05:00-sun:07:00', SnapshotWindow: '04:00-06:00' }), 'pf-elasticache-snapshot-window');
    silent(rg({ PreferredMaintenanceWindow: 'sun:05:00-sun:07:00', SnapshotWindow: '07:00-09:00' }), 'pf-elasticache-snapshot-window');
    silent(rg({ PreferredMaintenanceWindow: 'sun:23:00-mon:01:00', SnapshotWindow: '05:00-07:00' }), 'pf-elasticache-snapshot-window');
    fires(mdb({ MaintenanceWindow: 'sun:05:00-sun:07:00', SnapshotWindow: '06:00-08:00' }), 'pf-memorydb-snapshot-window');
    silent(mdb({ MaintenanceWindow: 'sun:05:00-sun:07:00', SnapshotWindow: '10:00-12:00' }), 'pf-memorydb-snapshot-window');
  });

  test('retention, port and identifiers', () => {
    fires(rg({ SnapshotRetentionLimit: 36 }), 'pf-elasticache-snapshot-retention');
    fires(cc({ SnapshotRetentionLimit: 1 }), 'pf-elasticache-snapshot-retention');
    silent(cc({ Engine: 'redis', SnapshotRetentionLimit: 1 }), 'pf-elasticache-snapshot-retention');
    silent(rg({ SnapshotRetentionLimit: 35 }), 'pf-elasticache-snapshot-retention');
    fires(mdb({ SnapshotRetentionLimit: 36 }), 'pf-memorydb-snapshot-retention');
    fires(cc({ Port: 8005 }), 'pf-elasticache-port');
    fires(cc({ Port: 1149 }), 'pf-elasticache-port');
    silent(cc({ Port: 8004 }), 'pf-elasticache-port');
    silent(cc({ Port: 8006 }), 'pf-elasticache-port');
    fires(mdb({ Port: 100 }), 'pf-memorydb-port');
    fires(rg({ ReplicationGroupId: '1cdkpf' }), 'pf-elasticache-identifier');
    fires(rg({ ReplicationGroupId: 'cdkpf-' }), 'pf-elasticache-identifier');
    fires(cc({ ClusterName: 'cdkpf--x' }), 'pf-elasticache-identifier');
    fires(rg({ ReplicationGroupId: 'c'.repeat(41) }), 'pf-elasticache-identifier');
    silent(rg({ ReplicationGroupId: 'cdkpf-probe-1' }), 'pf-elasticache-identifier');
    silent(rg({ ReplicationGroupId: { Ref: 'AWS::StackName' } }), 'pf-elasticache-identifier');
  });

  test('replication group combinations', () => {
    fires(rg({ AuthToken: 'cdkpfBenchToken12345', TransitEncryptionEnabled: false }), 'pf-elasticache-auth-token');
    fires(rg({ AuthToken: 'short', TransitEncryptionEnabled: true }), 'pf-elasticache-auth-token');
    fires(rg({ AuthToken: 'cdkpf/BenchToken1234', TransitEncryptionEnabled: true }), 'pf-elasticache-auth-token');
    fires(rg({ AuthToken: 'cdkpf@BenchToken1234', TransitEncryptionEnabled: true }), 'pf-elasticache-auth-token');
    silent(rg({ AuthToken: 'cdkpfBenchToken12345', TransitEncryptionEnabled: true }), 'pf-elasticache-auth-token');
    fires(rg({ AutomaticFailoverEnabled: true, NumCacheClusters: 1 }), 'pf-elasticache-replication-group-clusters');
    fires(rg({ NumCacheClusters: 2, NumNodeGroups: 2 }), 'pf-elasticache-replication-group-clusters');
    silent(rg({ AutomaticFailoverEnabled: true, NumCacheClusters: 2 }), 'pf-elasticache-replication-group-clusters');
    fires(rg({ KmsKeyId: `arn:aws:kms:${R}:${ACCT}:key/11111111-2222-3333-4444-555555555555` }), 'pf-elasticache-kms-key');
    fires(rg({ AtRestEncryptionEnabled: true, KmsKeyId: `arn:aws:kms:us-west-2:${ACCT}:key/11111111-2222-3333-4444-555555555555` }), 'pf-elasticache-kms-key');
    silent(rg({ AtRestEncryptionEnabled: true, KmsKeyId: `arn:aws:kms:${R}:${ACCT}:key/11111111-2222-3333-4444-555555555555` }), 'pf-elasticache-kms-key');
    fires(rg({ UserGroupIds: ['g'], TransitEncryptionEnabled: false }), 'pf-elasticache-user-group-transit-encryption');
    silent(rg({ UserGroupIds: ['g'], TransitEncryptionEnabled: true }), 'pf-elasticache-user-group-transit-encryption');
    fires(rg({ DataTieringEnabled: true }), 'pf-elasticache-data-tiering-node-type');
    silent(rg({ DataTieringEnabled: true, CacheNodeType: 'cache.r6gd.xlarge' }), 'pf-elasticache-data-tiering-node-type');
    fires(rg({ Engine: 'memcached' }), 'pf-elasticache-engine');
    fires(cc({ Engine: 'valkey' }), 'pf-elasticache-engine');
    silent(cc({ Engine: 'redis', NumCacheNodes: 1 }), 'pf-elasticache-engine');
    fires(rg({ NumNodeGroups: 2, SnapshottingClusterId: 'x-0001-001' }), 'pf-elasticache-snapshotting-cluster');
    silent(rg({ NumNodeGroups: 1, SnapshottingClusterId: 'x-0001-001' }), 'pf-elasticache-snapshotting-cluster');
  });

  test('cache cluster nodes, zones and snapshot sources', () => {
    fires(cc({ Engine: 'redis', NumCacheNodes: 2 }), 'pf-elasticache-cache-cluster-nodes');
    fires(cc({ AZMode: 'cross-az', NumCacheNodes: 1 }), 'pf-elasticache-cache-cluster-nodes');
    silent(cc({ AZMode: 'cross-az', NumCacheNodes: 2 }), 'pf-elasticache-cache-cluster-nodes');
    fires(cc({ NumCacheNodes: 2, PreferredAvailabilityZones: [`${R}a`] }), 'pf-elasticache-preferred-availability-zones');
    fires(rg({ NumCacheClusters: 2, PreferredCacheClusterAZs: [`${R}a`] }), 'pf-elasticache-preferred-availability-zones');
    silent(cc({ NumCacheNodes: 2, PreferredAvailabilityZones: [`${R}a`, `${R}c`] }), 'pf-elasticache-preferred-availability-zones');
    fires(cc({ SnapshotName: 'cdkpf-snap' }), 'pf-elasticache-snapshot-source-engine');
    fires(cc({ SnapshotArns: ['arn:aws:s3:::b/s.rdb'] }), 'pf-elasticache-snapshot-source-engine');
    silent(cc({ Engine: 'redis', NumCacheNodes: 1, SnapshotName: 'cdkpf-snap' }), 'pf-elasticache-snapshot-source-engine');
  });

  test('users, access strings and user groups', () => {
    fires(user({ NoPasswordRequired: true, Passwords: ['cdkpfBenchPassword1'] }), 'pf-elasticache-user-authentication');
    fires(user({ Passwords: ['short'] }), 'pf-elasticache-user-authentication');
    fires(user({ Passwords: ['a'.repeat(16), 'b'.repeat(16), 'c'.repeat(16)] }), 'pf-elasticache-user-authentication');
    fires(user({ AccessString: 'on ~* +@all' }), 'pf-elasticache-user-authentication');
    silent(user({ NoPasswordRequired: true, AccessString: 'on ~* +@all' }), 'pf-elasticache-user-authentication');
    silent(user({ Passwords: ['cdkpfBenchPassword1'] }), 'pf-elasticache-user-authentication');
    const acc = (s: string) => user({ NoPasswordRequired: true, AccessString: s });
    fires(acc('on ~* +@all nopass'), 'pf-elasticache-user-access-string');
    fires(acc('reset'), 'pf-elasticache-user-access-string');
    fires(acc('on ~* +@all extra-token'), 'pf-elasticache-user-access-string');
    fires(acc('on ~* +@notacategory'), 'pf-elasticache-user-access-string');
    silent(acc('on ~* +@all'), 'pf-elasticache-user-access-string');
    silent(acc('on ~key:* &* -@dangerous +get +@read'), 'pf-elasticache-user-access-string');
    silent(acc('off allkeys allcommands'), 'pf-elasticache-user-access-string');
    const group = (eng: string, uid: unknown, uname = 'cdkpfu', extra: Obj = {}) => user({ UserName: uname, NoPasswordRequired: true, AccessString: 'on ~* +@all', ...extra }, {
      UG: { Type: 'AWS::ElastiCache::UserGroup', Properties: { Engine: eng, UserGroupId: 'cdkpf', UserIds: [uid] } },
    });
    fires(group('redis', { Ref: 'U' }), 'pf-elasticache-user-group-default-user');
    silent(group('redis', { Ref: 'U' }, 'default'), 'pf-elasticache-user-group-default-user');
    silent(group('redis', 'default'), 'pf-elasticache-user-group-default-user');
    fires(group('valkey', { Ref: 'U' }), 'pf-elasticache-user-group-default-user');
  });

  test('memorydb cluster and user branches', () => {
    fires(mdb({ NumReplicasPerShard: 6 }), 'pf-memorydb-replicas-per-shard');
    silent(mdb({ NumReplicasPerShard: 5 }), 'pf-memorydb-replicas-per-shard');
    fires(mdb({ DataTiering: 'true' }), 'pf-memorydb-data-tiering-node-type');
    fires(mdb({ DataTiering: true }), 'pf-memorydb-data-tiering-node-type');
    silent(mdb({ DataTiering: 'true', NodeType: 'db.r6gd.xlarge' }), 'pf-memorydb-data-tiering-node-type');
    fires(mdb({ KmsKeyId: `arn:aws:kms:us-west-2:${ACCT}:key/11111111-2222-3333-4444-555555555555` }), 'pf-memorydb-kms-key-region');
    silent(mdb({ KmsKeyId: `arn:aws:kms:${R}:${ACCT}:key/11111111-2222-3333-4444-555555555555` }), 'pf-memorydb-kms-key-region');
    fires(mdb({ Engine: 'memcached' }), 'pf-memorydb-engine');
    silent(mdb({ Engine: 'redis' }), 'pf-memorydb-engine');
    const mu = (mode: Obj) => ({ Resources: { U: { Type: 'AWS::MemoryDB::User', Properties: { UserName: 'cdkpf', AccessString: 'on ~* &* +@all', AuthenticationMode: mode } } } });
    fires(mu({ Type: 'password', Passwords: ['short'] }), 'pf-memorydb-user-password');
    fires(mu({ Type: 'password' }), 'pf-memorydb-user-password');
    silent(mu({ Type: 'password', Passwords: ['cdkpfBenchPassword1'] }), 'pf-memorydb-user-password');
    silent(mu({ Type: 'iam' }), 'pf-memorydb-user-password');
  });
});

describe('kinesis / managed flink rules', () => {
  const R = 'ap-northeast-1';
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const fires = (tpl: unknown, id: string, region = R) => expect(ids(diagnoseTemplate(tpl, region))).toContain(id);
  const silent = (tpl: unknown, id: string, region = R) => expect(ids(diagnoseTemplate(tpl, region))).not.toContain(id);
  type Obj = Record<string, unknown>;

  const stream = (props: Obj) => ({ Resources: { S: { Type: 'AWS::Kinesis::Stream', Properties: props } } });
  const SARN = { 'Fn::GetAtt': ['S', 'Arn'] };
  const rp = (statement: Obj, arn: unknown = SARN) => ({
    Resources: {
      S: { Type: 'AWS::Kinesis::Stream', Properties: { ShardCount: 1 } },
      RP: {
        Type: 'AWS::Kinesis::ResourcePolicy',
        Properties: { ResourceArn: arn, ResourcePolicy: { Version: '2012-10-17', Statement: [statement] } },
      },
    },
  });
  const ROLE = {
    Type: 'AWS::IAM::Role',
    Properties: {
      AssumeRolePolicyDocument: {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Principal: { Service: 'kinesisanalytics.amazonaws.com' }, Action: 'sts:AssumeRole' }],
      },
    },
  };
  const app = (props: Obj, extra: Obj = {}) => ({
    Resources: {
      Role: ROLE,
      App: {
        Type: 'AWS::KinesisAnalyticsV2::Application',
        Properties: { RuntimeEnvironment: 'FLINK-1_20', ServiceExecutionRole: { 'Fn::GetAtt': ['Role', 'Arn'] }, ...props },
      },
      ...extra,
    },
  });

  test('stream mode drives ShardCount and warm throughput', () => {
    fires(stream({ StreamModeDetails: { StreamMode: 'ON_DEMAND' }, ShardCount: 1 }), 'pf-kinesis-on-demand-shard-count');
    fires(stream({ StreamModeDetails: { StreamMode: 'PROVISIONED' } }), 'pf-kinesis-provisioned-shard-count');
    // neither property set: CloudFormation sends PROVISIONED and fails with "ShardCount is expected when StreamMode=PROVISIONED" (real deploy 2026-12-10, fail.no-mode)
    fires(stream({}), 'pf-kinesis-provisioned-shard-count');
    silent(stream({ ShardCount: 1 }), 'pf-kinesis-provisioned-shard-count');
    fires(stream({ ShardCount: 1, WarmThroughputMiBps: 100 }), 'pf-kinesis-warm-throughput-shard-count');
    fires(stream({ StreamModeDetails: { StreamMode: 'PROVISIONED' }, WarmThroughputMiBps: 100 }), 'pf-kinesis-warm-throughput-shard-count');
    silent(stream({ StreamModeDetails: { StreamMode: 'ON_DEMAND' }, WarmThroughputMiBps: 100 }), 'pf-kinesis-warm-throughput-shard-count');
  });

  test('shard-level metrics and the encryption key region', () => {
    fires(stream({ ShardCount: 1, DesiredShardLevelMetrics: ['IncomingBytes', 'ALL'] }), 'pf-kinesis-shard-level-metrics-all');
    silent(stream({ ShardCount: 1, DesiredShardLevelMetrics: ['ALL'] }), 'pf-kinesis-shard-level-metrics-all');
    const key = (region: string) => stream({ ShardCount: 1, StreamEncryption: { EncryptionType: 'KMS', KeyId: `arn:aws:kms:${region}:123456789012:key/11111111-2222-3333-4444-555555555555` } });
    fires(key('us-west-2'), 'pf-kinesis-encryption-key-region');
    silent(key(R), 'pf-kinesis-encryption-key-region');
    silent(stream({ ShardCount: 1, StreamEncryption: { EncryptionType: 'KMS', KeyId: 'alias/aws/kinesis' } }), 'pf-kinesis-encryption-key-region');
  });

  test('consumers: region binding and per-stream name uniqueness', () => {
    const consumer = (logical: string, name: string, arn: unknown) => ({ [logical]: { Type: 'AWS::Kinesis::StreamConsumer', Properties: { ConsumerName: name, StreamARN: arn } } });
    const two = (a: Obj, b: Obj) => ({ Resources: { S: { Type: 'AWS::Kinesis::Stream', Properties: { ShardCount: 1 } }, S2: { Type: 'AWS::Kinesis::Stream', Properties: { ShardCount: 1 } }, ...a, ...b } });
    fires(two(consumer('C1', 'dup', SARN), consumer('C2', 'dup', SARN)), 'pf-kinesis-consumer-duplicate-name');
    // the same name on two different streams is fine — the pair is what must be unique
    silent(two(consumer('C1', 'dup', SARN), consumer('C2', 'dup', { 'Fn::GetAtt': ['S2', 'Arn'] })), 'pf-kinesis-consumer-duplicate-name');
    silent(two(consumer('C1', 'one', SARN), consumer('C2', 'two', SARN)), 'pf-kinesis-consumer-duplicate-name');
    fires({ Resources: consumer('C1', 'x', 'arn:aws:kinesis:us-west-2:123456789012:stream/other') }, 'pf-kinesis-consumer-stream-region');
    silent({ Resources: consumer('C1', 'x', `arn:aws:kinesis:${R}:123456789012:stream/other`) }, 'pf-kinesis-consumer-stream-region');
  });

  test('resource policy: target, actions and principal', () => {
    const base = { Sid: 'cdkpf', Effect: 'Allow', Principal: { AWS: '123456789012' }, Action: 'kinesis:GetRecords', Resource: SARN };
    silent(rp(base), 'pf-kinesis-resource-policy-resource');
    fires(rp({ ...base, Resource: '*' }), 'pf-kinesis-resource-policy-resource');
    fires(rp({ ...base, Resource: [SARN, 'arn:aws:kinesis:us-east-1:123456789012:stream/other'] }), 'pf-kinesis-resource-policy-resource');
    silent(rp({ ...base, Resource: [SARN] }), 'pf-kinesis-resource-policy-resource');
    // wildcards are rejected outright, even under the kinesis prefix
    fires(rp({ ...base, Action: 'kinesis:*' }), 'pf-kinesis-resource-policy-action');
    fires(rp({ ...base, Action: '*' }), 'pf-kinesis-resource-policy-action');
    fires(rp({ ...base, Action: ['kinesis:GetRecords', 'logs:PutLogEvents'] }), 'pf-kinesis-resource-policy-action');
    silent(rp({ ...base, Action: ['kinesis:GetRecords'] }), 'pf-kinesis-resource-policy-action');
    fires(rp({ Sid: 'cdkpf', Effect: 'Allow', Action: 'kinesis:GetRecords', Resource: SARN }), 'pf-kinesis-resource-policy-principal');
    fires(rp({ ...base, Principal: undefined, NotPrincipal: { AWS: '123456789012' } }), 'pf-kinesis-resource-policy-principal');
    silent(rp(base), 'pf-kinesis-resource-policy-principal');
    fires(rp(base, 'arn:aws:kinesis:us-west-2:123456789012:stream/other'), 'pf-kinesis-resource-policy-region');
    silent(rp(base, `arn:aws:kinesis:${R}:123456789012:stream/other`), 'pf-kinesis-resource-policy-region');
  });

  test('flink configuration blocks need ConfigurationType CUSTOM', () => {
    const flink = (fc: Obj) => app({ ApplicationConfiguration: { FlinkApplicationConfiguration: fc } });
    fires(flink({ CheckpointConfiguration: { ConfigurationType: 'DEFAULT', MinPauseBetweenCheckpoints: 1000 } }), 'pf-kinesisanalytics-checkpoint-configuration-type');
    silent(flink({ CheckpointConfiguration: { ConfigurationType: 'DEFAULT' } }), 'pf-kinesisanalytics-checkpoint-configuration-type');
    fires(flink({ ParallelismConfiguration: { ConfigurationType: 'DEFAULT', AutoScalingEnabled: true } }), 'pf-kinesisanalytics-parallelism-configuration-type');
    fires(flink({ MonitoringConfiguration: { ConfigurationType: 'DEFAULT', MetricsLevel: 'TASK' } }), 'pf-kinesisanalytics-monitoring-configuration-type');
    silent(flink({ MonitoringConfiguration: { ConfigurationType: 'CUSTOM', MetricsLevel: 'TASK' } }), 'pf-kinesisanalytics-monitoring-configuration-type');
    fires(flink({ ParallelismConfiguration: { ConfigurationType: 'CUSTOM', ParallelismPerKPU: 16 } }), 'pf-kinesisanalytics-parallelism-per-kpu');
    silent(flink({ ParallelismConfiguration: { ConfigurationType: 'CUSTOM', ParallelismPerKPU: 8 } }), 'pf-kinesisanalytics-parallelism-per-kpu');
  });

  test('runtime environment gates the mode and the configuration blocks', () => {
    for (const rt of ['FLINK-1_6', 'FLINK-1_8', 'FLINK-1_11', 'ZEPPELIN-FLINK-2_0']) {
      fires(app({ RuntimeEnvironment: rt, ApplicationMode: rt.startsWith('ZEPPELIN') ? 'INTERACTIVE' : 'STREAMING' }), 'pf-kinesisanalytics-runtime-deprecated');
    }
    silent(app({ RuntimeEnvironment: 'FLINK-1_18' }), 'pf-kinesisanalytics-runtime-deprecated');
    fires(app({ RuntimeEnvironment: 'SQL-1_0' }), 'pf-kinesisanalytics-sql-runtime-unsupported');
    fires(app({ ApplicationMode: 'INTERACTIVE' }), 'pf-kinesisanalytics-application-mode-runtime');
    fires(app({ RuntimeEnvironment: 'ZEPPELIN-FLINK-3_0', ApplicationConfiguration: { ZeppelinApplicationConfiguration: {} } }), 'pf-kinesisanalytics-application-mode-runtime');
    silent(app({ RuntimeEnvironment: 'ZEPPELIN-FLINK-3_0', ApplicationMode: 'INTERACTIVE', ApplicationConfiguration: { ZeppelinApplicationConfiguration: {} } }), 'pf-kinesisanalytics-application-mode-runtime');
    silent(app({ ApplicationMode: 'STREAMING' }), 'pf-kinesisanalytics-application-mode-runtime');
    fires(app({ ApplicationConfiguration: { SqlApplicationConfiguration: {} } }), 'pf-kinesisanalytics-sql-configuration-runtime');
    fires(app({ ApplicationConfiguration: { ZeppelinApplicationConfiguration: {} } }), 'pf-kinesisanalytics-zeppelin-configuration-runtime');
    fires(app({ RuntimeEnvironment: 'ZEPPELIN-FLINK-3_0', ApplicationMode: 'INTERACTIVE', ApplicationConfiguration: { ZeppelinApplicationConfiguration: {}, ApplicationSnapshotConfiguration: { SnapshotsEnabled: true } } }), 'pf-kinesisanalytics-snapshot-runtime');
    silent(app({ ApplicationConfiguration: { ApplicationSnapshotConfiguration: { SnapshotsEnabled: true } } }), 'pf-kinesisanalytics-snapshot-runtime');
    // SnapshotsEnabled false deploys on a Studio runtime (measured 2026-12-17)
    silent(app({ RuntimeEnvironment: 'ZEPPELIN-FLINK-3_0', ApplicationMode: 'INTERACTIVE', ApplicationConfiguration: { ApplicationSnapshotConfiguration: { SnapshotsEnabled: false } } }), 'pf-kinesisanalytics-snapshot-runtime');
    fires(app({ RuntimeEnvironment: 'ZEPPELIN-FLINK-3_0', ApplicationMode: 'INTERACTIVE', ApplicationConfiguration: { ZeppelinApplicationConfiguration: {}, ApplicationSystemRollbackConfiguration: { RollbackEnabled: true } } }), 'pf-kinesisanalytics-system-rollback-runtime');
  });

  test('application code: content type, member and Studio note JSON', () => {
    const code = (rt: string, mode: Obj, cfg: Obj) => app({ RuntimeEnvironment: rt, ...mode, ApplicationConfiguration: { ApplicationCodeConfiguration: cfg, ...(rt.startsWith('ZEPPELIN') ? { ZeppelinApplicationConfiguration: {} } : {}) } });
    const S3 = { S3ContentLocation: { BucketARN: 'arn:aws:s3:::cdkpf', FileKey: 'app.jar' } };
    fires(code('FLINK-1_20', {}, { CodeContentType: 'PLAINTEXT', CodeContent: { TextContent: 'x' } }), 'pf-kinesisanalytics-code-content-type');
    silent(code('FLINK-1_20', {}, { CodeContentType: 'ZIPFILE', CodeContent: S3 }), 'pf-kinesisanalytics-code-content-type');
    fires(code('ZEPPELIN-FLINK-3_0', { ApplicationMode: 'INTERACTIVE' }, { CodeContentType: 'ZIPFILE', CodeContent: S3 }), 'pf-kinesisanalytics-code-content-type');
    fires(code('FLINK-1_20', {}, { CodeContentType: 'ZIPFILE', CodeContent: { TextContent: 'x' } }), 'pf-kinesisanalytics-code-content-member');
    fires(code('FLINK-1_20', {}, { CodeContentType: 'ZIPFILE', CodeContent: {} }), 'pf-kinesisanalytics-code-content-member');
    silent(code('FLINK-1_20', {}, { CodeContentType: 'ZIPFILE', CodeContent: S3 }), 'pf-kinesisanalytics-code-content-member');
    const note = (text: string) => code('ZEPPELIN-FLINK-3_0', { ApplicationMode: 'INTERACTIVE' }, { CodeContentType: 'PLAINTEXT', CodeContent: { TextContent: text } });
    fires(note('%flink.ssql SELECT 1'), 'pf-kinesisanalytics-zeppelin-note-json');
    fires(note('{"paragraphs":[]}'), 'pf-kinesisanalytics-zeppelin-note-json');
    silent(note('{"id":"2A94M5J1Z","name":"cdkpf","paragraphs":[]}'), 'pf-kinesisanalytics-zeppelin-note-json');
  });

  test('encryption key type, Studio artifacts and the Glue catalog region', () => {
    const enc = (cfg: Obj) => app({ ApplicationConfiguration: { ApplicationEncryptionConfiguration: cfg } });
    fires(enc({ KeyType: 'AWS_OWNED_KEY', KeyId: 'alias/aws/kinesisanalytics' }), 'pf-kinesisanalytics-encryption-key-type');
    fires(enc({ KeyType: 'CUSTOMER_MANAGED_KEY' }), 'pf-kinesisanalytics-encryption-key-type');
    silent(enc({ KeyType: 'CUSTOMER_MANAGED_KEY', KeyId: 'alias/cdkpf' }), 'pf-kinesisanalytics-encryption-key-type');
    silent(enc({ KeyType: 'AWS_OWNED_KEY' }), 'pf-kinesisanalytics-encryption-key-type');
    const studio = (cfg: Obj) => app({ RuntimeEnvironment: 'ZEPPELIN-FLINK-3_0', ApplicationMode: 'INTERACTIVE', ApplicationConfiguration: { ZeppelinApplicationConfiguration: cfg } });
    const maven = { GroupId: 'org.apache.flink', ArtifactId: 'flink-connector-kafka', Version: '1.15.4' };
    fires(studio({ CustomArtifactsConfiguration: [{ ArtifactType: 'UDF' }] }), 'pf-kinesisanalytics-custom-artifact-source');
    silent(studio({ CustomArtifactsConfiguration: [{ ArtifactType: 'DEPENDENCY_JAR', MavenReference: maven }] }), 'pf-kinesisanalytics-custom-artifact-source');
    fires(studio({ CustomArtifactsConfiguration: [{ ArtifactType: 'UDF', MavenReference: maven }] }), 'pf-kinesisanalytics-maven-artifact-type');
    silent(studio({ CustomArtifactsConfiguration: [{ ArtifactType: 'DEPENDENCY_JAR', MavenReference: maven }] }), 'pf-kinesisanalytics-maven-artifact-type');
    const glue = (region: string) => studio({ CatalogConfiguration: { GlueDataCatalogConfiguration: { DatabaseARN: `arn:aws:glue:${region}:123456789012:database/cdkpf` } } });
    fires(glue('eu-west-1'), 'pf-kinesisanalytics-glue-database-region');
    silent(glue(R), 'pf-kinesisanalytics-glue-database-region');
    fires(studio({ CatalogConfiguration: { GlueDataCatalogConfiguration: {} } }), 'pf-kinesisanalytics-glue-catalog-database');
    fires(studio({ CatalogConfiguration: {} }), 'pf-kinesisanalytics-glue-catalog-database');
    silent(glue(R), 'pf-kinesisanalytics-glue-catalog-database');
    silent(studio({ CatalogConfiguration: { 'Fn::If': ['C', { GlueDataCatalogConfiguration: { DatabaseARN: 'x' } }, { Ref: 'AWS::NoValue' }] } }), 'pf-kinesisanalytics-glue-catalog-database');
    fires(studio({ MonitoringConfiguration: {} }), 'pf-kinesisanalytics-zeppelin-log-level');
    silent(studio({ MonitoringConfiguration: { LogLevel: 'INFO' } }), 'pf-kinesisanalytics-zeppelin-log-level');
  });

  test('property groups, log streams, the service role account and SQL-only resources', () => {
    const groups = (gs: Obj[]) => app({ ApplicationConfiguration: { EnvironmentProperties: { PropertyGroups: gs } } });
    fires(groups([{ PropertyGroupId: 'a', PropertyMap: { k: '1' } }, { PropertyGroupId: 'a', PropertyMap: { k: '2' } }]), 'pf-kinesisanalytics-property-group-duplicate');
    silent(groups([{ PropertyGroupId: 'a', PropertyMap: { k: '1' } }, { PropertyGroupId: 'b', PropertyMap: { k: '2' } }]), 'pf-kinesisanalytics-property-group-duplicate');
    fires(groups([{ PropertyGroupId: 'a' }]), 'pf-kinesisanalytics-property-group-members');
    fires(groups([{ PropertyGroupId: 'a', PropertyMap: {} }]), 'pf-kinesisanalytics-property-group-members');
    fires(groups([{ PropertyMap: { k: '1' } }]), 'pf-kinesisanalytics-property-group-members');
    silent(groups([{ PropertyGroupId: 'a', PropertyMap: { k: '1' } }]), 'pf-kinesisanalytics-property-group-members');
    fires(app({ ApplicationConfiguration: { EnvironmentProperties: {} } }), 'pf-kinesisanalytics-property-group-members');
    silent(groups([]), 'pf-kinesisanalytics-property-group-members');
    silent(groups([{ PropertyGroupId: 'a', PropertyMap: { Ref: 'Map' } }]), 'pf-kinesisanalytics-property-group-members');
    fires(groups([{ PropertyGroupId: 'a', PropertyMap: { k: '' } }]), 'pf-kinesisanalytics-property-value-length');
    fires(groups([{ PropertyGroupId: 'a', PropertyMap: { k: 'a'.repeat(2049) } }]), 'pf-kinesisanalytics-property-value-length');
    silent(groups([{ PropertyGroupId: 'a', PropertyMap: { k: 'a'.repeat(2048), j: '1' } }]), 'pf-kinesisanalytics-property-value-length');
    silent(groups([{ PropertyGroupId: 'a', PropertyMap: { k: { Ref: 'P' } } }]), 'pf-kinesisanalytics-property-value-length');
    const log = (arn: string) => app({}, { Log: { Type: 'AWS::KinesisAnalyticsV2::ApplicationCloudWatchLoggingOption', Properties: { ApplicationName: { Ref: 'App' }, CloudWatchLoggingOption: { LogStreamARN: arn } } } });
    fires(log(`arn:aws:logs:${R}:123456789012:log-group:cdkpf`), 'pf-kinesisanalytics-log-stream-arn');
    silent(log(`arn:aws:logs:${R}:123456789012:log-group:cdkpf:log-stream:s`), 'pf-kinesisanalytics-log-stream-arn');
    fires(app({ ServiceExecutionRole: 'arn:aws:iam::999988887777:role/other' }), 'pf-kinesisanalytics-service-role-account');
    silent(app({ ServiceExecutionRole: 'arn:aws:iam::123456789012:role/own' }), 'pf-kinesisanalytics-service-role-account');
    const refData = app({}, { Ref1: { Type: 'AWS::KinesisAnalyticsV2::ApplicationReferenceDataSource', Properties: { ApplicationName: { Ref: 'App' }, ReferenceDataSource: { TableName: 'REF', S3ReferenceDataSource: { BucketARN: 'arn:aws:s3:::cdkpf', FileKey: 'r.csv' }, ReferenceSchema: { RecordFormat: { RecordFormatType: 'JSON', MappingParameters: { JSONMappingParameters: { RecordRowPath: '$' } } }, RecordColumns: [{ Name: 'C', SqlType: 'VARCHAR(4)' }] } } } } });
    fires(refData, 'pf-kinesisanalytics-sql-only-resource');
    // an application imported by name carries no runtime to judge
    silent({ Resources: { Ref1: { ...refData.Resources.Ref1, Properties: { ...(refData.Resources.Ref1 as any).Properties, ApplicationName: 'imported-app' } } } }, 'pf-kinesisanalytics-sql-only-resource');
  });
});

// 書式ルールの正規表現には長さの端が埋まっていることがある（`{1,40}` など）。比較演算子が
// 出ないので boundaryProblem からは完全に見えず、フィクスチャは書式のほうしか触っていない。
// 端そのものは実機で確かめてある（下の各コメント）ので、枝はここで押さえる。
describe('length bounds embedded in format regexes (#226)', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const rep = (n: number, c = 'a') => c.repeat(n);

  test('route 53 CIDR location name: 16 characters, 17 rejected', () => {
    // bench 2026-09-14 us-east-1: ChangeCidrCollection at 17 -> "cvc-maxLength-valid: Value
    // 'aaaaaaaaaaaaaaaaa' with length = '17' is not facet-valid with respect to maxLength '16'
    // for type 'CidrLocationNameDefaultNotAllowed'"; 16 accepted.
    const rec = (loc: string) => ({
      Resources: {
        R: {
          Type: 'AWS::Route53::RecordSet',
          Properties: {
            Name: 'www.example.com',
            Type: 'A',
            TTL: '60',
            ResourceRecords: ['192.0.2.1'],
            HostedZoneId: 'Z1111111111111',
            SetIdentifier: 's1',
            CidrRoutingConfig: { CollectionId: '00000000-0000-0000-0000-000000000000', LocationName: loc },
          },
        },
      },
    });
    expect(ids(diagnoseTemplate(rec(rep(17))))).toContain('pf-route53-cidr-location-name-format');
    expect(ids(diagnoseTemplate(rec(rep(16))))).not.toContain('pf-route53-cidr-location-name-format');
  });

  test('ELB rule http-request-method: 40 characters, 41 rejected', () => {
    // bench 2026-09-14 us-east-1: 41 -> "Condition value for 'http-request-method' cannot
    // contain more than 40 characters"; the fixture keeps the charset case.
    const rule = (method: string) => ({
      Resources: {
        R: {
          Type: 'AWS::ElasticLoadBalancingV2::ListenerRule',
          Properties: {
            ListenerArn: 'arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/x/1/2',
            Priority: 1,
            Actions: [{ Type: 'fixed-response', FixedResponseConfig: { StatusCode: '200' } }],
            Conditions: [{ Field: 'http-request-method', HttpRequestMethodConfig: { Values: [method] } }],
          },
        },
      },
    });
    expect(ids(diagnoseTemplate(rule(rep(41, 'A'))))).toContain('pf-elbv2-rule-http-method-charset');
    expect(ids(diagnoseTemplate(rule(rep(40, 'A'))))).not.toContain('pf-elbv2-rule-http-method-charset');
  });

  test('ECS Service Connect DNS name: 127 characters, 128 rejected', () => {
    // bench 2026-09-14 us-east-1: 128 -> "The DNS name that you provided is invalid. ...
    // Up to 127 characters are allowed."
    const svc = (dns: string) => ({
      Resources: {
        S: {
          Type: 'AWS::ECS::Service',
          Properties: {
            Cluster: 'c',
            TaskDefinition: 'td',
            ServiceConnectConfiguration: { Enabled: true, Services: [{ PortName: 'p', ClientAliases: [{ Port: 80, DnsName: dns }] }] },
          },
        },
      },
    });
    expect(ids(diagnoseTemplate(svc(rep(128))))).toContain('pf-ecs-svc-connect-client-alias-dns-name');
    expect(ids(diagnoseTemplate(svc(rep(127))))).not.toContain('pf-ecs-svc-connect-client-alias-dns-name');
  });

  test('SSM association instance ids: 17 hex digits, 18 rejected', () => {
    // bench 2026-09-14 us-east-1: CreateAssociation with i- and mi- at 18 hex ->
    // "Invalid InstanceId format: i-000000000000000000"; i- at 17 was accepted.
    const assoc = (id: string) => ({
      Resources: {
        A: { Type: 'AWS::SSM::Association', Properties: { Name: 'AWS-RunShellScript', Parameters: { commands: ['echo'] }, Targets: [{ Key: 'InstanceIds', Values: [id] }] } },
      },
    });
    expect(ids(diagnoseTemplate(assoc(`i-${rep(18, '0')}`)))).toContain('pf-ssm-association-targets');
    expect(ids(diagnoseTemplate(assoc(`i-${rep(17, '0')}`)))).not.toContain('pf-ssm-association-targets');
    expect(ids(diagnoseTemplate(assoc(`mi-${rep(18, '0')}`)))).toContain('pf-ssm-association-targets');
    expect(ids(diagnoseTemplate(assoc(`mi-${rep(17, '0')}`)))).not.toContain('pf-ssm-association-targets');
  });
});

/**
 * デプロイは通り、実行のたびに失敗するもの（Lambda の ZipFile と Handler、AWS マネージドキーで
 * 暗号化した配送先）のうち、fail フィクスチャ 1 枚では踏めない分岐と、止めない形。
 */
describe('post-deploy run failures', () => {
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const fires = (tpl: unknown, id: string) => expect(ids(diagnoseTemplate(tpl))).toContain(id);
  const silent = (tpl: unknown, id: string) => expect(ids(diagnoseTemplate(tpl))).not.toContain(id);
  const ROLE = 'arn:aws:iam::123456789012:role/r';
  const fn = (Runtime: string, Handler: unknown, ZipFile: unknown) =>
    ({ Resources: { F: { Type: 'AWS::Lambda::Function', Properties: { Runtime, Handler, Role: ROLE, Code: { ZipFile } } } } });

  test('pf-lambda-zipfile-handler-module', () => {
    const RULE = 'pf-lambda-zipfile-handler-module';
    const PY = 'def handler(e, c):\n  return 1\n';
    // Python imports everything before the last dot
    fires(fn('python3.13', 'index.sub.handler', PY), RULE);
    silent(fn('python3.13', 'index.handler', PY), RULE);
    // Node.js loads the file before the first dot and walks the rest
    silent(fn('nodejs22.x', 'index.obj.handler', 'exports.obj = { handler: async () => 1 };'), RULE);
    // a Handler without a dot fails differently (Bad handler); not judged here
    silent(fn('python3.13', 'handler', PY), RULE);
    // a Join of literals is folded into the code CloudFormation writes; one that takes a parameter is not judged
    fires(fn('python3.13', 'app.handler', { 'Fn::Join': ['', ['def handler(e, c):\n', '  return 1\n']] }), RULE);
    silent({ Parameters: { P: { Type: 'String' } }, ...fn('python3.13', 'app.handler', { 'Fn::Join': ['', ['def handler(e, c):\n', { Ref: 'P' }]] }) }, RULE);
    // only the runtimes that support ZipFile, and only inline code
    silent(fn('java21', 'app.Handler::handle', PY), RULE);
    silent({ Resources: { F: { Type: 'AWS::Lambda::Function', Properties: { Runtime: 'python3.13', Handler: 'app.handler', Role: ROLE, Code: { S3Bucket: 'b', S3Key: 'k.zip' } } } } }, RULE);
  });

  test('pf-lambda-zipfile-handler-missing', () => {
    const RULE = 'pf-lambda-zipfile-handler-missing';
    // the name has to appear as a whole word
    fires(fn('python3.13', 'index.handler', 'def handler_x(e, c):\n  return 1\n'), RULE);
    silent(fn('python3.13', 'index.handler', 'def handler(e, c):\n  return 1\n'), RULE);
    // any appearance counts, even a comment
    silent(fn('nodejs22.x', 'index.main', '// main\nexports.handler = async () => 1;'), RULE);
    // code that can define names without spelling them
    silent(fn('python3.13', 'index.handler', 'from helpers import *\n'), RULE);
    silent(fn('python3.13', 'index.handler', "globals()['hand' + 'ler'] = lambda e, c: 1\n"), RULE);
    silent(fn('nodejs22.x', 'index.handler', "module.exports = require('/opt/nodejs/app');"), RULE);
    silent(fn('nodejs22.x', 'index.handler', "Object.assign(exports, require('/opt/nodejs/app'));"), RULE);
    // a wrong module is the other rule's
    silent(fn('python3.13', 'app.handler', 'def x(e, c):\n  return 1\n'), RULE);
    // names outside the identifier pattern are not judged
    silent(fn('nodejs22.x', 'index.$h', 'exports.x = 1;'), RULE);
  });

  const QUEUE = (Properties: unknown) => ({ Type: 'AWS::SQS::Queue', Properties });
  const AMK_Q = QUEUE({ KmsMasterKeyId: 'alias/aws/sqs' });
  test('pf-sqs-aws-managed-key-delivery', () => {
    const RULE = 'pf-sqs-aws-managed-key-delivery';
    const Q = { 'Fn::GetAtt': ['Q', 'Arn'] };
    const topic = (Protocol: string, q = AMK_Q) => ({ Resources: { Q: q, T: { Type: 'AWS::SNS::Topic', Properties: { Subscription: [{ Protocol, Endpoint: Q }] } } } });
    // a subscription written inline on the topic
    fires(topic('sqs'), RULE);
    // the alias ARN form names the same key
    fires(topic('sqs', QUEUE({ KmsMasterKeyId: 'arn:aws:kms:us-east-1:123456789012:alias/aws/sqs' })), RULE);
    // SSE-SQS and customer managed keys work
    silent(topic('sqs', QUEUE({ SqsManagedSseEnabled: true })), RULE);
    silent(topic('sqs', QUEUE({ KmsMasterKeyId: 'alias/my-key' })), RULE);
    // a queue read by its own role (event source mapping) is not a delivery by SNS or EventBridge
    silent({ Resources: { Q: AMK_Q, M: { Type: 'AWS::Lambda::EventSourceMapping', Properties: { FunctionName: 'f', EventSourceArn: Q } } } }, RULE);
    // an EventBridge dead-letter queue is used only on failures
    silent({ Resources: { Q: AMK_Q, R: { Type: 'AWS::Events::Rule', Properties: { ScheduleExpression: 'rate(1 hour)', Targets: [{ Id: 't', Arn: 'arn:aws:sns:us-east-1:123456789012:t', DeadLetterConfig: { Arn: Q } }] } } } }, RULE);
  });

  test('pf-sns-aws-managed-key-delivery', () => {
    const RULE = 'pf-sns-aws-managed-key-delivery';
    const T = (Properties: unknown) => ({ Type: 'AWS::SNS::Topic', Properties });
    const composite = (t: unknown, key = 'OKActions') => ({ Resources: { T: t, C: { Type: 'AWS::CloudWatch::CompositeAlarm', Properties: { AlarmRule: 'ALARM(a)', [key]: [{ Ref: 'T' }] } } } });
    // composite alarms publish the same way
    fires(composite(T({ KmsMasterKeyId: 'alias/aws/sns' })), RULE);
    fires(composite(T({ KmsMasterKeyId: 'alias/aws/sns' }), 'InsufficientDataActions'), RULE);
    silent(composite(T({})), RULE);
    silent(composite(T({ KmsMasterKeyId: 'alias/my-key' })), RULE);
    // an SQS queue's AWS managed key is the other rule's
    silent(composite(T({ KmsMasterKeyId: 'alias/aws/sqs' })), RULE);
  });
  test('pf-lambda-cfnresponse-import', () => {
    const RULE = 'pf-lambda-cfnresponse-import';
    const py = (code: string) => fn('python3.13', 'index.handler', code + '\ndef handler(e, c):\n  return 1\n');
    fires(py('import json, cfnresponse'), RULE);
    fires(py('from cfnresponse import send'), RULE);
    // the exact statement anywhere bundles the module for every form
    silent(py('import cfnresponse'), RULE);
    silent(py('import cfnresponse\nfrom cfnresponse import send'), RULE);
    silent(py('    import cfnresponse as cr'), RULE);
    // a mention outside an import is not judged; Node.js has its own module rules
    silent(py('# cfnresponse is not used'), RULE);
    silent(fn('nodejs22.x', 'index.handler', "const r = require('cfnresponse');\nexports.handler = async () => 1;"), RULE);
  });

  const TRUSTING = (svc: unknown) => ({ Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: svc }, Action: 'sts:AssumeRole' }] } } });
  const ROLE_ARN = { 'Fn::GetAtt': ['R', 'Arn'] };
  test('pf-apigw-lambda-integration-post / pf-apigw-integration-credentials-trust', () => {
    const POST = 'pf-apigw-lambda-integration-post';
    const TRUST = 'pf-apigw-integration-credentials-trust';
    const LAMBDA_URI = { 'Fn::Join': ['', ['arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/', { 'Fn::GetAtt': ['F', 'Arn'] }, '/invocations']] };
    const method = (Integration: unknown, R: unknown = TRUSTING('apigateway.amazonaws.com')) => ({
      Resources: {
        F: fn('python3.13', 'index.handler', 'def handler(e, c):\n  return 1\n').Resources.F,
        R,
        M: { Type: 'AWS::ApiGateway::Method', Properties: { RestApiId: 'a', ResourceId: 'r', HttpMethod: 'GET', AuthorizationType: 'NONE', Integration } },
      },
    });
    fires(method({ Type: 'AWS', IntegrationHttpMethod: 'GET', Uri: LAMBDA_URI }), POST);
    silent(method({ Type: 'AWS_PROXY', IntegrationHttpMethod: 'POST', Uri: LAMBDA_URI }), POST);
    // only a Uri that is visibly a Lambda invocation
    silent(method({ Type: 'AWS', IntegrationHttpMethod: 'GET', Uri: 'arn:aws:apigateway:us-east-1:s3:path/b/k' }), POST);
    silent(method({ Type: 'HTTP', IntegrationHttpMethod: 'GET', Uri: 'https://example.com' }), POST);
    const withRole = (R: unknown) => method({ Type: 'AWS_PROXY', IntegrationHttpMethod: 'POST', Uri: LAMBDA_URI, Credentials: ROLE_ARN }, R);
    fires(withRole(TRUSTING('lambda.amazonaws.com')), TRUST);
    silent(withRole(TRUSTING(['lambda.amazonaws.com', 'apigateway.amazonaws.com'])), TRUST);
    silent(withRole(TRUSTING('apigateway.amazonaws.com.cn')), TRUST);
    // a trust policy that would need evaluating is not judged
    silent(withRole(TRUSTING('*')), TRUST);
    silent(withRole({ Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Statement: [{ Effect: 'Allow', Principal: '*', Action: 'sts:AssumeRole' }] } } }), TRUST);
    silent(withRole(TRUSTING({ 'Fn::Sub': 'apigateway.${AWS::URLSuffix}' })), TRUST);
    // the caller's own credentials
    silent(method({ Type: 'AWS_PROXY', IntegrationHttpMethod: 'POST', Uri: LAMBDA_URI, Credentials: 'arn:aws:iam::*:user/*' }, TRUSTING('lambda.amazonaws.com')), TRUST);
  });

  test('pf-events-target-role-trust', () => {
    const TRUST = 'pf-events-target-role-trust';
    const rule = (target: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({
      Resources: {
        C: { Type: 'AWS::ECS::Cluster', Properties: {} },
        R: TRUSTING('events.amazonaws.com'),
        ...extra,
        E: { Type: 'AWS::Events::Rule', Properties: { ScheduleExpression: 'rate(1 hour)', Targets: [{ Id: 't', Arn: { 'Fn::GetAtt': ['C', 'Arn'] }, RoleArn: ROLE_ARN, ...target }] } },
      },
    });
    // EventBridge assumes the role for an ECS target, not for a Lambda one
    fires(rule({}, { R: TRUSTING('ecs-tasks.amazonaws.com') }), TRUST);
    silent(rule({}), TRUST);
    silent(rule({ Arn: 'arn:aws:lambda:us-east-1:123456789012:function:f' }, { R: TRUSTING('ecs-tasks.amazonaws.com') }), TRUST);
    fires(rule({ Arn: 'arn:aws:states:us-east-1:123456789012:stateMachine:s' }, { R: TRUSTING('ecs-tasks.amazonaws.com') }), TRUST);
  });

  test('pf-events-target-ecs-fargate-network-mode', () => {
    const RULE = 'pf-events-target-ecs-fargate-network-mode';
    const tpl = (LaunchType: string, NetworkMode?: string) => ({
      Resources: {
        T: { Type: 'AWS::ECS::TaskDefinition', Properties: { RequiresCompatibilities: ['EC2'], NetworkMode, Cpu: '256', Memory: '512', ContainerDefinitions: [{ Name: 'a', Image: 'i' }] } },
        E: {
          Type: 'AWS::Events::Rule',
          Properties: {
            ScheduleExpression: 'rate(1 hour)',
            Targets: [{
              Id: 't',
              Arn: 'arn:aws:ecs:us-east-1:123456789012:cluster/c',
              RoleArn: 'arn:aws:iam::123456789012:role/r',
              EcsParameters: { TaskDefinitionArn: { Ref: 'T' }, LaunchType },
            }],
          },
        },
      },
    });
    fires(tpl('FARGATE', 'bridge'), RULE);
    // an absent NetworkMode is bridge
    fires(tpl('FARGATE'), RULE);
    // Fargate runs an EC2-only task definition as long as it is awsvpc
    silent(tpl('FARGATE', 'awsvpc'), RULE);
    silent(tpl('EC2', 'bridge'), RULE);
  });

  test('pf-scheduler-target-ecs-fargate-network-mode / pf-scheduler-target-role-trust', () => {
    const MODE = 'pf-scheduler-target-ecs-fargate-network-mode';
    const TRUST = 'pf-scheduler-target-role-trust';
    const tpl = (LaunchType: string, NetworkMode?: string, R: unknown = TRUSTING('scheduler.amazonaws.com')) => ({
      Resources: {
        R,
        T: { Type: 'AWS::ECS::TaskDefinition', Properties: { NetworkMode, Cpu: '256', Memory: '512', ContainerDefinitions: [{ Name: 'a', Image: 'i' }] } },
        S: {
          Type: 'AWS::Scheduler::Schedule',
          Properties: {
            ScheduleExpression: 'rate(1 hour)',
            FlexibleTimeWindow: { Mode: 'OFF' },
            Target: { Arn: 'arn:aws:ecs:us-east-1:123456789012:cluster/c', RoleArn: ROLE_ARN, EcsParameters: { TaskDefinitionArn: { Ref: 'T' }, LaunchType } },
          },
        },
      },
    });
    fires(tpl('FARGATE', 'bridge'), MODE);
    fires(tpl('FARGATE'), MODE);
    silent(tpl('FARGATE', 'awsvpc'), MODE);
    silent(tpl('EC2', 'bridge'), MODE);
    fires(tpl('EC2', 'bridge', TRUSTING('events.amazonaws.com')), TRUST);
    silent(tpl('EC2', 'bridge'), TRUST);
  });

  test('pf-apigw-body-lambda-integration-post', () => {
    const RULE = 'pf-apigw-body-lambda-integration-post';
    const api = (integration: Record<string, unknown>) => ({
      Resources: {
        F: fn('python3.13', 'index.handler', 'def handler(e, c):\n  return 1\n').Resources.F,
        A: {
          Type: 'AWS::ApiGateway::RestApi',
          Properties: {
            Body: {
              openapi: '3.0.1',
              info: { title: 't', version: '1' },
              paths: { '/': { get: { 'x-amazon-apigateway-integration': integration } } },
            },
          },
        },
      },
    });
    const uri = { 'Fn::Sub': 'arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/${F.Arn}/invocations' };
    fires(api({ type: 'aws_proxy', httpMethod: 'GET', uri }), RULE);
    silent(api({ type: 'aws_proxy', httpMethod: 'POST', uri }), RULE);
    silent(api({ type: 'http_proxy', httpMethod: 'GET', uri: 'https://example.com' }), RULE);
  });

  test('pf-backup-selection-role-trust', () => {
    const BACKUP = 'pf-backup-selection-role-trust';
    const sel = (R: unknown) => ({
      Resources: {
        R,
        S: { Type: 'AWS::Backup::BackupSelection', Properties: { BackupPlanId: 'p', BackupSelection: { SelectionName: 's', IamRoleArn: ROLE_ARN, Resources: ['*'] } } },
      },
    });
    fires(sel(TRUSTING('lambda.amazonaws.com')), BACKUP);
    silent(sel(TRUSTING('backup.amazonaws.com')), BACKUP);
  });
});

/**
 * 2026-10-17 のレビューで見つかった個別ルールの誤検知と、刈り込みで黙る形。
 */
describe('rule-level findings from the 2026-10-17 review', () => {
  const custom = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);

  // Datadog / New Relic の Layer は Handler を書き換え、元の Handler を環境変数に移す。
  // Layer があれば、index 以外のモジュールも cfnresponse も Layer から読める
  test('a handler or module that a Layer supplies is not flagged', () => {
    const ids = custom(diagnoseTemplate({ Resources: { Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] } } }, FnNode: { Type: 'AWS::Lambda::Function', Properties: { Runtime: 'nodejs20.x', Handler: '/opt/nodejs/node_modules/datadog-lambda-js/handler.handler', Role: { 'Fn::GetAtt': ['Role', 'Arn'] }, Layers: ['arn:aws:lambda:us-east-1:464622532012:layer:Datadog-Node20-x:115'], Environment: { Variables: { DD_LAMBDA_HANDLER: 'index.handler' } }, Code: { ZipFile: 'exports.handler = async () => ({ statusCode: 200 });' } } }, FnPy: { Type: 'AWS::Lambda::Function', Properties: { Runtime: 'python3.12', Handler: 'datadog_lambda.handler.handler', Role: { 'Fn::GetAtt': ['Role', 'Arn'] }, Layers: ['arn:aws:lambda:us-east-1:464622532012:layer:Datadog-Python312:101'], Environment: { Variables: { DD_LAMBDA_HANDLER: 'index.handler' } }, Code: { ZipFile: 'def handler(event, context):\n    return {}\n' } } }, FnCfn: { Type: 'AWS::Lambda::Function', Properties: { Runtime: 'python3.12', Handler: 'index.handler', Role: { 'Fn::GetAtt': ['Role', 'Arn'] }, Layers: ['arn:aws:lambda:us-east-1:123456789012:layer:my-cfnresponse:1'], Code: { ZipFile: 'from cfnresponse import send, SUCCESS\ndef handler(event, context):\n    send(event, context, SUCCESS, {})\n' } } } } }));
    expect(ids).not.toContain('pf-lambda-zipfile-handler-module');
    expect(ids).not.toContain('pf-lambda-cfnresponse-import');
  });

  // Lambda の管理 API（GetFunctionConfiguration など）への GET は正しい AWS 統合
  test('a GET to a Lambda management API is not an Invoke', () => {
    const ids = custom(diagnoseTemplate({ Resources: { Role: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'apigateway.amazonaws.com' }, Action: 'sts:AssumeRole' }] }, ManagedPolicyArns: ['arn:aws:iam::aws:policy/AWSLambda_ReadOnlyAccess'] } }, Api: { Type: 'AWS::ApiGateway::RestApi', Properties: { Name: 'a' } }, M: { Type: 'AWS::ApiGateway::Method', Properties: { RestApiId: { Ref: 'Api' }, ResourceId: { 'Fn::GetAtt': ['Api', 'RootResourceId'] }, HttpMethod: 'GET', AuthorizationType: 'NONE', Integration: { Type: 'AWS', IntegrationHttpMethod: 'GET', Credentials: { 'Fn::GetAtt': ['Role', 'Arn'] }, Uri: 'arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/my-function/configuration' } } }, Api2: { Type: 'AWS::ApiGateway::RestApi', Properties: { Name: 'b', Body: { openapi: '3.0.1', info: { title: 'b', version: '1' }, paths: { '/fn': { get: { 'x-amazon-apigateway-integration': { type: 'aws', httpMethod: 'GET', credentials: 'arn:aws:iam::123456789012:role/r', uri: 'arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/my-function', responses: { default: { statusCode: '200' } } } } } } } } } } }));
    expect(ids).not.toContain('pf-apigw-lambda-integration-post');
    expect(ids).not.toContain('pf-apigw-body-lambda-integration-post');
  });

  // 刈り込みは meta.resourceTypes だけを見る。ルールが読む型が宣言に無いと、その型だけの
  // テンプレートではルールごと外れて黙る
  test.each([
    ['pf-route53-zonename-trailing-dot', 'AWS::Route53::RecordSetGroup'],
    ...['RolePolicy', 'UserPolicy', 'GroupPolicy'].map((t) => ['pf-iam-policy-action-vendor-wildcard', `AWS::IAM::${t}`]),
  ])('%s survives pruning on a template with only %s', (id, type) => {
    expect(prune(BUNDLED_RULES, new Set([type])).map((r) => r.id)).toContain(id);
  });

  test('the RecordSetGroup branch of the trailing-dot rule fires', () => {
    expect(custom(diagnoseTemplate({ Resources: { G: { Type: 'AWS::Route53::RecordSetGroup', Properties: { HostedZoneName: 'example.com', RecordSets: [{ Name: 'a.example.com.', Type: 'A', TTL: '60', ResourceRecords: ['192.0.2.1'] }] } } } }))).toContain('pf-route53-zonename-trailing-dot');
  });

  test('the IAM grammar rules fire on a stand-alone RolePolicy', () => {
    expect(custom(diagnoseTemplate({ Resources: { P: { Type: 'AWS::IAM::RolePolicy', Properties: { RoleName: 'existing-role', PolicyName: 'p', PolicyDocument: { Version: '2012-10-17', Statement: [{ Sid: 's1', Effect: 'Allow', Action: '*:GetObject', Resource: 'arn:aws:s3:::b/*' }, { Sid: 's2', Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::b/*', Condition: { DateGreaterThan: { 'aws:CurrentTime': 'tomorrow' } } }] } } } } }))).toContain('pf-iam-policy-action-vendor-wildcard');
  });
});

/**
 * 共通ライブラリ（rules/_lib）が組み込み関数を読み違えて、デプロイできるテンプレートで
 * 鳴っていた形（2026-10-17 のレビューで実測）。どれも両方の枝がデプロイできる。
 */
describe('intrinsics the shared libraries must not misread', () => {
  const silent = (tpl: unknown, ids: string[], region?: string) => {
    const fired = diagnoseTemplate(tpl, region).filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
    expect(fired.filter((id) => ids.includes(id))).toEqual([]);
  };

  test('a NoValue branch is not the number 0 (glue)', () => {
    silent({ Parameters: { Big: { Type: 'String', Default: 'no' } }, Conditions: { Small: { 'Fn::Equals': [{ Ref: 'Big' }, 'no'] } }, Resources: { J: { Type: 'AWS::Glue::Job', Properties: { Role: 'arn:aws:iam::123456789012:role/glue', GlueVersion: '4.0', Command: { Name: 'glueetl', ScriptLocation: 's3://b/s.py' }, WorkerType: { 'Fn::If': ['Small', { Ref: 'AWS::NoValue' }, 'G.1X'] }, NumberOfWorkers: { 'Fn::If': ['Small', { Ref: 'AWS::NoValue' }, 10] } } } } }, ['pf-glue-job-number-of-workers-min']);
  });

  test('a NoValue branch is not the number 0 (memorydb port)', () => {
    silent({ Parameters: { Port: { Type: 'String', Default: '' } }, Conditions: { DefaultPort: { 'Fn::Equals': [{ Ref: 'Port' }, ''] } }, Resources: { M: { Type: 'AWS::MemoryDB::Cluster', Properties: { ClusterName: 'pf', NodeType: 'db.t4g.small', ACLName: 'open-access', Port: { 'Fn::If': ['DefaultPort', { Ref: 'AWS::NoValue' }, 6380] } } } } }, ['pf-memorydb-port']);
  });

  test('a NoValue branch is not the number 0 (backup lifecycle)', () => {
    silent({ Conditions: { Short: { 'Fn::Equals': [{ Ref: 'AWS::Region' }, 'us-east-1'] } }, Resources: { P: { Type: 'AWS::Backup::BackupPlan', Properties: { BackupPlan: { BackupPlanName: 'p', BackupPlanRule: [{ RuleName: 'r', TargetBackupVault: 'Default', Lifecycle: { MoveToColdStorageAfterDays: { 'Fn::If': ['Short', { Ref: 'AWS::NoValue' }, 30] }, DeleteAfterDays: { 'Fn::If': ['Short', 30, 120] } } }] } } } } }, ['pf-backup-lifecycle-cold-to-delete-gap']);
  });

  test('an Fn::If statement is not read as a statement', () => {
    silent({ Parameters: { Env: { Type: 'String', Default: 'prod' } }, Conditions: { IsProd: { 'Fn::Equals': [{ Ref: 'Env' }, 'prod'] } }, Resources: { P: { Type: 'AWS::IAM::ManagedPolicy', Properties: { PolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::b/*' }, { 'Fn::If': ['IsProd', { Effect: 'Allow', Action: 's3:PutObject', Resource: 'arn:aws:s3:::b/*' }, { Ref: 'AWS::NoValue' }] }] } } } } }, ['pf-iam-policy-action-required', 'pf-iam-policy-effect-case', 'pf-iam-policy-effect-required', 'pf-iam-policy-statement-resource-required', 'pf-iam-policy-statement-unknown-field']);
  });

  test('an Fn::If over the whole Statement is not read as a statement', () => {
    silent({ Parameters: { Env: { Type: 'String', Default: 'prod' } }, Conditions: { IsProd: { 'Fn::Equals': [{ Ref: 'Env' }, 'prod'] } }, Resources: { P: { Type: 'AWS::IAM::ManagedPolicy', Properties: { PolicyDocument: { Version: '2012-10-17', Statement: { 'Fn::If': ['IsProd', [{ Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws:s3:::b/*' }], [{ Effect: 'Allow', Action: 's3:ListBucket', Resource: 'arn:aws:s3:::b' }]] } } } } } }, ['pf-iam-policy-action-required', 'pf-iam-policy-effect-case', 'pf-iam-policy-effect-required', 'pf-iam-policy-statement-resource-required', 'pf-iam-policy-statement-unknown-field']);
  });

  test('the string "true" is on (opensearch)', () => {
    silent({ Resources: { D: { Type: 'AWS::OpenSearchService::Domain', Properties: { EngineVersion: 'OpenSearch_2.19', ClusterConfig: { InstanceType: 'r6g.large.search', InstanceCount: 1 }, EBSOptions: { EBSEnabled: true, VolumeSize: 10, VolumeType: 'gp3' }, AdvancedSecurityOptions: { Enabled: true, InternalUserDatabaseEnabled: true, MasterUserOptions: { MasterUserName: 'admin', MasterUserPassword: 'Passw0rd!Passw0rd' } }, EncryptionAtRestOptions: { Enabled: 'true' }, NodeToNodeEncryptionOptions: { Enabled: 'true' }, DomainEndpointOptions: { EnforceHTTPS: 'true' } } } } }, ['pf-opensearch-fgac-requires-encryption-at-rest', 'pf-opensearch-fgac-requires-enforce-https', 'pf-opensearch-fgac-requires-node-to-node']);
  });

  test('a parameter defaulting to "true" is on (opensearch)', () => {
    silent({ Parameters: { Enc: { Type: 'String', Default: 'true', AllowedValues: ['true', 'false'] } }, Resources: { D: { Type: 'AWS::OpenSearchService::Domain', Properties: { EngineVersion: 'OpenSearch_2.19', ClusterConfig: { InstanceType: 'r6g.large.search', InstanceCount: 1 }, EBSOptions: { EBSEnabled: true, VolumeSize: 10, VolumeType: 'gp3' }, AdvancedSecurityOptions: { Enabled: true, InternalUserDatabaseEnabled: true, MasterUserOptions: { MasterUserName: 'admin', MasterUserPassword: 'Passw0rd!Passw0rd' } }, EncryptionAtRestOptions: { Enabled: { Ref: 'Enc' } }, NodeToNodeEncryptionOptions: { Enabled: true }, DomainEndpointOptions: { EnforceHTTPS: true } } } } }, ['pf-opensearch-fgac-requires-encryption-at-rest']);
  });

  test('an unresolved flag is not off (opensearch)', () => {
    silent({ Parameters: { Enc: { Type: 'String', AllowedValues: ['true', 'false'] } }, Resources: { D: { Type: 'AWS::OpenSearchService::Domain', Properties: { EngineVersion: 'OpenSearch_2.19', ClusterConfig: { InstanceType: 'r6g.large.search', InstanceCount: 1 }, EBSOptions: { EBSEnabled: true, VolumeSize: 10, VolumeType: 'gp3' }, AdvancedSecurityOptions: { Enabled: true, InternalUserDatabaseEnabled: true, MasterUserOptions: { MasterUserName: 'admin', MasterUserPassword: 'Passw0rd!Passw0rd' } }, EncryptionAtRestOptions: { Enabled: { Ref: 'Enc' } }, NodeToNodeEncryptionOptions: { Enabled: true }, DomainEndpointOptions: { EnforceHTTPS: true } } } } }, ['pf-opensearch-fgac-requires-encryption-at-rest']);
  });

  test('a list under an Fn::If parent is not counted twice (msk)', () => {
    silent({ Parameters: { Big: { Type: 'String', Default: 'no' } }, Conditions: { C: { 'Fn::Equals': [{ Ref: 'Big' }, 'yes'] } }, Resources: { Cluster: { Type: 'AWS::MSK::Cluster', Properties: { ClusterName: 'pf', KafkaVersion: '3.9.x', NumberOfBrokerNodes: 3, BrokerNodeGroupInfo: { 'Fn::If': ['C', { InstanceType: 'kafka.m5.large', ClientSubnets: ['subnet-0a', 'subnet-0b', 'subnet-0c'], StorageInfo: { EBSStorageInfo: { VolumeSize: 100 } } }, { InstanceType: 'kafka.t3.small', ClientSubnets: ['subnet-0a', 'subnet-0b', 'subnet-0c'], StorageInfo: { EBSStorageInfo: { VolumeSize: 10 } } }] } } } } }, ['pf-msk-client-subnets-count', 'pf-msk-client-subnets-distinct', 'pf-msk-broker-count-multiple-of-az']);
  });

  test('a Ref PlatformCapabilities is not the EC2 default (batch)', () => {
    silent({ Parameters: { Caps: { Type: 'CommaDelimitedList' } }, Resources: { JD: { Type: 'AWS::Batch::JobDefinition', Properties: { Type: 'container', PlatformCapabilities: { Ref: 'Caps' }, ContainerProperties: { Image: 'public.ecr.aws/amazonlinux/amazonlinux:2', ExecutionRoleArn: 'arn:aws:iam::123456789012:role/exec', NetworkConfiguration: { AssignPublicIp: 'ENABLED' }, ResourceRequirements: [{ Type: 'VCPU', Value: '1' }, { Type: 'MEMORY', Value: '2048' }], FargatePlatformConfiguration: { PlatformVersion: 'LATEST' }, RuntimePlatform: { CpuArchitecture: 'X86_64', OperatingSystemFamily: 'LINUX' } } } } } }, ['pf-batch-jd-fargate-platform-config-on-ec2', 'pf-batch-jd-runtime-platform-ec2-only']);
  });

  test('an Fn::If PlatformCapabilities is not both EC2 and Fargate (batch)', () => {
    silent({ Parameters: { Mode: { Type: 'String', AllowedValues: ['fargate', 'ec2'], Default: 'fargate' } }, Conditions: { UseFargate: { 'Fn::Equals': [{ Ref: 'Mode' }, 'fargate'] } }, Resources: { JD: { Type: 'AWS::Batch::JobDefinition', Properties: { Type: 'container', PlatformCapabilities: { 'Fn::If': ['UseFargate', ['FARGATE'], ['EC2']] }, ContainerProperties: { Image: 'public.ecr.aws/amazonlinux/amazonlinux:2', ExecutionRoleArn: 'arn:aws:iam::123456789012:role/exec', NetworkConfiguration: { AssignPublicIp: 'ENABLED' }, ResourceRequirements: [{ Type: 'VCPU', Value: '1' }, { Type: 'MEMORY', Value: '2048' }], FargatePlatformConfiguration: { 'Fn::If': ['UseFargate', { PlatformVersion: 'LATEST' }, { Ref: 'AWS::NoValue' }] }, RuntimePlatform: { 'Fn::If': ['UseFargate', { CpuArchitecture: 'X86_64', OperatingSystemFamily: 'LINUX' }, { Ref: 'AWS::NoValue' }] } } } } } }, ['pf-batch-jd-fargate-platform-config-on-ec2', 'pf-batch-jd-runtime-platform-ec2-only']);
  });

  test('keys inside an Fn::If block are not missing (opensearch cognito)', () => {
    silent({ Parameters: { UseCognito: { Type: 'String', Default: 'yes' } }, Conditions: { C: { 'Fn::Equals': [{ Ref: 'UseCognito' }, 'yes'] } }, Resources: { D: { Type: 'AWS::OpenSearchService::Domain', Properties: { EngineVersion: 'OpenSearch_2.19', ClusterConfig: { InstanceType: 'r6g.large.search', InstanceCount: 1 }, EBSOptions: { EBSEnabled: true, VolumeSize: 10, VolumeType: 'gp3' }, CognitoOptions: { 'Fn::If': ['C', { Enabled: true, RoleArn: 'arn:aws:iam::123456789012:role/r', UserPoolId: 'us-east-1_abcdef', IdentityPoolId: 'us-east-1:11111111-2222-3333-4444-555555555555' }, { Ref: 'AWS::NoValue' }] }, EncryptionAtRestOptions: { Enabled: true }, NodeToNodeEncryptionOptions: { Enabled: true }, DomainEndpointOptions: { EnforceHTTPS: true } } } } }, ['pf-opensearch-cognito-requires-ids']);
  });

  test('Ref and GetAtt of the same VPC are the same VPC (lambda)', () => {
    silent({ Resources: { V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } }, S: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'V' }, CidrBlock: '10.0.0.0/24', AvailabilityZone: 'us-east-1a' } }, G: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'g', VpcId: { 'Fn::GetAtt': ['V', 'VpcId'] } } }, R: { Type: 'AWS::IAM::Role', Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] } } }, F: { Type: 'AWS::Lambda::Function', Properties: { Runtime: 'python3.12', Handler: 'index.handler', Role: { 'Fn::GetAtt': ['R', 'Arn'] }, Code: { ZipFile: 'def handler(e,c):\n  return 1\n' }, VpcConfig: { SubnetIds: [{ Ref: 'S' }], SecurityGroupIds: [{ 'Fn::GetAtt': ['G', 'GroupId'] }] } } } } }, ['pf-lambda-vpc-same-vpc']);
  });

  test('aws-iso-e is the partition of eu-isoe-west-1', () => {
    silent({ Resources: { P: { Type: 'AWS::IAM::ManagedPolicy', Properties: { PolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 's3:GetObject', Resource: 'arn:aws-iso-e:s3:::b/*' }] } } } } }, ['pf-iam-policy-resource-partition'], 'eu-isoe-west-1');
  });
  test('an Fn::If over a whole list does not duplicate its entries (dynamodb)', () => {
    silent({ Parameters: { SortKey: { Type: 'String', Default: '' } }, Conditions: { HasSort: { 'Fn::Not': [{ 'Fn::Equals': [{ Ref: 'SortKey' }, ''] }] } }, Resources: { T: { Type: 'AWS::DynamoDB::Table', Properties: { BillingMode: 'PAY_PER_REQUEST', AttributeDefinitions: { 'Fn::If': ['HasSort', [{ AttributeName: 'pk', AttributeType: 'S' }, { AttributeName: 'sk', AttributeType: 'S' }], [{ AttributeName: 'pk', AttributeType: 'S' }]] }, KeySchema: { 'Fn::If': ['HasSort', [{ AttributeName: 'pk', KeyType: 'HASH' }, { AttributeName: 'sk', KeyType: 'RANGE' }], [{ AttributeName: 'pk', KeyType: 'HASH' }]] } } } } }, ['pf-dynamodb-duplicate-attribute-definitions']);
  });

  test('an Fn::If over a whole list does not duplicate its entries (batch job queue)', () => {
    silent({ Parameters: { UseSpot: { Type: 'String', AllowedValues: ['yes', 'no'], Default: 'yes' } }, Conditions: { Spot: { 'Fn::Equals': [{ Ref: 'UseSpot' }, 'yes'] } }, Resources: { JQ: { Type: 'AWS::Batch::JobQueue', Properties: { Priority: 1, ComputeEnvironmentOrder: { 'Fn::If': ['Spot', [{ ComputeEnvironment: 'arn:aws:batch:us-east-1:123456789012:compute-environment/spot', Order: 1 }, { ComputeEnvironment: 'arn:aws:batch:us-east-1:123456789012:compute-environment/od', Order: 2 }], [{ ComputeEnvironment: 'arn:aws:batch:us-east-1:123456789012:compute-environment/od', Order: 1 }]] } } } } }, ['pf-batch-jq-ce-order-duplicate-ce', 'pf-batch-jq-ce-order-duplicate-order']);
  });
});

/**
 * フィクスチャは符号化済みの base64 文字列で境界に乗せてある。CDK がふつうに出す
 * `{"Fn::Base64": "<literal>"}` の形もエンジンが先に符号化して同じ経路に届くことを、境界の
 * 両側で確かめる。しきい値は復号後のバイト数を計算した値なので boundaryProblem からは見えない。
 */
describe('user data written as Fn::Base64 sits on the same boundary', () => {
  const ud = (n: number) => ({ Resources: { I: { Type: 'AWS::EC2::Instance', Properties: { ImageId: 'ami-0123456789abcdef0', InstanceType: 't3.micro', UserData: { 'Fn::Base64': 'x'.repeat(n) } } } } });

  test.each([[16385, true], [16384, false]])('Fn::Base64 user data of %d bytes fires: %s', (n, fires) => {
    expect(diagnoseTemplate(ud(n)).some((d) => d.source === 'CUSTOM' && d.ruleId === 'pf-ec2-userdata-size')).toBe(fires);
  });
});

/**
 * 2026-11-25 に、デプロイ済みで安定している CDK アプリの合成テンプレートから見つかった誤検知
 * （#409〜#413）。どれも「ルールの条件が、裏付けた証拠より広かった」もの。
 */
describe('false positives found on deployed apps (2026-11-25)', () => {
  const fired = (tpl: unknown, id: string, region?: string) =>
    diagnoseTemplate(tpl, region).filter((d) => d.source === 'CUSTOM' && d.ruleId === id);

  test('#409: ContainerName/ContainerPort are required, not rejected, for an SRV registry', () => {
    const tpl = (recordType: string) => ({
      Resources: {
        Ns: { Type: 'AWS::ServiceDiscovery::PrivateDnsNamespace', Properties: { Name: 'app.local', Vpc: 'vpc-0123456789abcdef0' } },
        Disc: {
          Type: 'AWS::ServiceDiscovery::Service',
          Properties: { NamespaceId: { 'Fn::GetAtt': ['Ns', 'Id'] }, DnsConfig: { DnsRecords: [{ Type: recordType, TTL: 10 }], RoutingPolicy: 'MULTIVALUE' } },
        },
        Cluster: { Type: 'AWS::ECS::Cluster' },
        TaskDef: {
          Type: 'AWS::ECS::TaskDefinition',
          Properties: {
            RequiresCompatibilities: ['FARGATE'],
            NetworkMode: 'awsvpc',
            Cpu: '256',
            Memory: '512',
            ContainerDefinitions: [{ Name: 'web', Image: 'public.ecr.aws/docker/library/nginx:latest', PortMappings: [{ ContainerPort: 3000 }] }],
          },
        },
        Svc: {
          Type: 'AWS::ECS::Service',
          Properties: {
            Cluster: { Ref: 'Cluster' },
            TaskDefinition: { Ref: 'TaskDef' },
            LaunchType: 'FARGATE',
            DesiredCount: 1,
            NetworkConfiguration: { AwsvpcConfiguration: { Subnets: ['subnet-0123456789abcdef0'] } },
            ServiceRegistries: [{ RegistryArn: { 'Fn::GetAtt': ['Disc', 'Arn'] }, ContainerName: 'web', ContainerPort: 3000 }],
          },
        },
      },
    });
    expect(fired(tpl('SRV'), 'pf-ecs-svc-registries-port-with-awsvpc')).toEqual([]);
    expect(fired(tpl('A'), 'pf-ecs-svc-registries-port-with-awsvpc')).toHaveLength(1);
    // 登録先をテンプレート内でたどれないときは黙る
    const imported = tpl('A');
    (imported.Resources.Svc.Properties.ServiceRegistries[0] as any).RegistryArn = 'arn:aws:servicediscovery:us-east-1:123456789012:service/srv-0123456789abcdef';
    expect(fired(imported, 'pf-ecs-svc-registries-port-with-awsvpc')).toEqual([]);
  });

  test('#410: the parameter named by AutomationTargetParameterName counts as supplied', () => {
    const tpl = (withTarget: boolean) => ({
      Resources: {
        Runbook: {
          Type: 'AWS::SSM::Document',
          Properties: {
            DocumentType: 'Automation',
            Content: {
              schemaVersion: '0.3',
              parameters: { InstanceId: { type: 'String' }, Mode: { type: 'String', default: 'verify' } },
              mainSteps: [{ name: 'run', action: 'aws:executeAwsApi', inputs: { Service: 'ec2', Api: 'DescribeInstances', InstanceIds: ['{{ InstanceId }}'] } }],
            },
          },
        },
        Assoc: {
          Type: 'AWS::SSM::Association',
          Properties: {
            Name: { Ref: 'Runbook' },
            ...(withTarget ? { AutomationTargetParameterName: 'InstanceId' } : {}),
            Targets: [{ Key: 'tag:PatchGroup', Values: ['web'] }],
            Parameters: { Mode: ['verify'] },
            ScheduleExpression: 'cron(0 3 ? * * *)',
          },
        },
      },
    });
    const missing = (t: unknown) => fired(t, 'pf-ssm-association-document').filter((d) => /requires parameter 'InstanceId'/.test(d.message));
    expect(missing(tpl(true))).toEqual([]);
    expect(missing(tpl(false))).toHaveLength(1);
  });

  test('#411: hyphens are allowed in a REST API stage name, a space still is not', () => {
    const tpl = (stageName: string) => ({
      Resources: {
        Api: { Type: 'AWS::ApiGateway::RestApi', Properties: { Name: 'demo' } },
        Stage: { Type: 'AWS::ApiGateway::Stage', Properties: { RestApiId: { Ref: 'Api' }, DeploymentId: 'abc123', StageName: stageName } },
      },
    });
    expect(fired(tpl('my-app-live'), 'pf-apigw-stage-name-charset')).toEqual([]);
    expect(fired(tpl('my app'), 'pf-apigw-stage-name-charset')).toHaveLength(1);
  });

  test('HTTP/WebSocket API stage names take hyphens and $default in any case (CloudFormation 2026-12-10)', () => {
    const tpl = (stageName: string) => ({
      Resources: {
        Api: { Type: 'AWS::ApiGatewayV2::Api', Properties: { Name: 'h', ProtocolType: 'HTTP' } },
        X: { Type: 'AWS::ApiGatewayV2::Stage', Properties: { ApiId: { Ref: 'Api' }, StageName: stageName } },
      },
    });
    for (const ok of ['my-app-live', '$Default', '$default', 'prod_1']) {
      expect(fired(tpl(ok), 'pf-apigwv2-stage-name-charset')).toEqual([]);
    }
    for (const bad of ['a.b', '$foo', 'bad stage']) {
      expect(fired(tpl(bad), 'pf-apigwv2-stage-name-charset')).toHaveLength(1);
    }
  });

  test('#412: a provider that is not in the template is a warning, since it can be added outside CloudFormation', () => {
    const ds = fired({
      Resources: {
        Pool: { Type: 'AWS::Cognito::UserPool' },
        Client: {
          Type: 'AWS::Cognito::UserPoolClient',
          Properties: {
            UserPoolId: { Ref: 'Pool' },
            SupportedIdentityProviders: ['CorporateSAML'],
            AllowedOAuthFlows: ['code'],
            AllowedOAuthFlowsUserPoolClient: true,
            AllowedOAuthScopes: ['openid'],
            CallbackURLs: ['https://example.com/callback'],
          },
        },
      },
    }, 'pf-cognito-supported-identity-providers-exists');
    expect(ds.map((d) => d.severity)).toEqual(['WARN']);
  });

  test('#413: public layers of aws-lambda-web-adapter and Powertools are not cross-account shares to ask for', () => {
    const tpl = (layer: string) => ({
      Resources: {
        Role: {
          Type: 'AWS::IAM::Role',
          Properties: { AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] } },
        },
        Fn: {
          Type: 'AWS::Lambda::Function',
          Properties: { Runtime: 'nodejs22.x', Handler: 'run.sh', Role: { 'Fn::GetAtt': ['Role', 'Arn'] }, Code: { ZipFile: 'x' }, Architectures: ['arm64'], Layers: [layer] },
        },
      },
    });
    for (const layer of [
      'arn:aws:lambda:us-east-1:753240598075:layer:LambdaAdapterLayerArm64:28',
      'arn:aws:lambda:us-east-1:017000801446:layer:AWSLambdaPowertoolsPythonV3-python313-arm64:7',
      'arn:aws:lambda:us-east-1:094274105915:layer:AWSLambdaPowertoolsTypeScriptV2:24',
    ]) {
      expect(fired(tpl(layer), 'pf-lambda-layer-cross-account-needs-permission', 'us-east-1')).toEqual([]);
    }
    expect(fired(tpl('arn:aws:lambda:us-east-1:111122223333:layer:Private:1'), 'pf-lambda-layer-cross-account-needs-permission', 'us-east-1')).toHaveLength(1);
  });
});

describe('pf-ssm-parameter-tier does not read an omitted Tier as Standard (#461)', () => {
  // PutParameter without Tier uses the account's default tier, which can be Advanced or Intelligent-Tiering.
  const param = (props: Record<string, unknown>) => ({ Resources: { P: { Type: 'AWS::SSM::Parameter', Properties: { Type: 'String', ...props } } } });
  const found = (tpl: unknown) => diagnoseTemplate(tpl).filter((d) => d.source === 'CUSTOM' && d.ruleId === 'pf-ssm-parameter-tier').map((d) => d.severity);
  test('an omitted Tier over 4096 characters only warns', () => {
    expect(found(param({ Value: 'x'.repeat(4097) }))).toEqual(['WARN']);
  });
  test('an omitted Tier with Policies only warns', () => {
    expect(found(param({ Value: 'x', Policies: '[{"Type":"Expiration","Version":"1.0","Attributes":{"Timestamp":"2030-01-01T00:00:00.000Z"}}]' }))).toEqual(['WARN']);
  });
  test('an omitted Tier over 8192 characters is an error on every tier', () => {
    expect(found(param({ Value: 'x'.repeat(8193) })).sort()).toEqual(['ERROR', 'WARN']);
  });
  test('an omitted Tier at 4096 characters is clean', () => {
    expect(found(param({ Value: 'x'.repeat(4096) }))).toEqual([]);
  });
  test('an explicit Standard over 4096 characters is still an error', () => {
    expect(found(param({ Tier: 'Standard', Value: 'x'.repeat(4097) }))).toEqual(['ERROR']);
  });
  test('Intelligent-Tiering over 4096 characters is clean', () => {
    expect(found(param({ Tier: 'Intelligent-Tiering', Value: 'x'.repeat(8192) }))).toEqual([]);
  });
});

describe('variant review 2026-12-06: values the API accepts that the rules used to reject', () => {
  const R = 'us-east-1';
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const fires = (tpl: unknown, id: string) => expect(ids(diagnoseTemplate(tpl, R))).toContain(id);
  const silent = (tpl: unknown, id: string) => expect(ids(diagnoseTemplate(tpl, R))).not.toContain(id);
  const one = (Type: string, Properties: Record<string, unknown>) => ({ Resources: { X: { Type, Properties } } });

  test('Athena engine versions that ListEngineVersions returns', () => {
    const wg = (v: string) => one('AWS::Athena::WorkGroup', { Name: 'w', WorkGroupConfiguration: { EngineVersion: { SelectedEngineVersion: v } } });
    for (const v of ['Apache Spark version 3.5', 'DuckDB', 'AUTO']) silent(wg(v), 'pf-athena-wg-engine-version-enum');
    fires(wg('Athena engine version 9'), 'pf-athena-wg-engine-version-enum');
  });

  test('RDS event source types from the RDS API model', () => {
    const es = (v: string) => one('AWS::RDS::EventSubscription', { SnsTopicArn: 'arn:aws:sns:us-east-1:123456789012:t', SourceType: v });
    for (const v of ['zero-etl', 'db-shard-group', 'integration-s3tables']) silent(es(v), 'pf-rds-event-subscription-source-type-values');
    fires(es('db-nothing'), 'pf-rds-event-subscription-source-type-values');
  });

  test('S3 event names added in 2025', () => {
    const b = (e: string) => one('AWS::S3::Bucket', { NotificationConfiguration: { QueueConfigurations: [{ Event: e, Queue: 'arn:aws:sqs:us-east-1:123456789012:q' }] } });
    for (const e of ['s3:ObjectRetention:Put', 's3:ObjectAnnotation:*', 's3:MultipartUpload:Aborted']) silent(b(e), 'pf-s3-notification-event-name');
    fires(b('s3:ObjectCreated:Nope'), 'pf-s3-notification-event-name');
  });

  test('CloudFront PriceClass None', () => {
    const d = (pc: string) => one('AWS::CloudFront::Distribution', { DistributionConfig: { Enabled: true, PriceClass: pc, DefaultCacheBehavior: { TargetOriginId: 'o', ViewerProtocolPolicy: 'allow-all', CachePolicyId: '658327ea-f89d-4fab-a63d-7e88639e58f6' }, Origins: [{ Id: 'o', DomainName: 'example.com', CustomOriginConfig: { OriginProtocolPolicy: 'https-only' } }] } });
    silent(d('None'), 'pf-cloudfront-price-class-enum');
    fires(d('PriceClass_300'), 'pf-cloudfront-price-class-enum');
  });

  test('review 2: values the bot found the rules still rejected', () => {
    const brand = (cat: string) => one('AWS::Cognito::ManagedLoginBranding', { UserPoolId: 'p', Assets: [{ Category: cat, ColorMode: 'LIGHT', Extension: 'ICO', Bytes: 'AA==' }] });
    silent(brand('IDP_BUTTON_ICON'), 'pf-cognito-managed-login-branding-asset-extension');
    fires(brand('FORM_LOGO'), 'pf-cognito-managed-login-branding-asset-extension');
    const ca = (r: string) => one('AWS::CloudWatch::CompositeAlarm', { AlarmName: 'a', AlarmRule: r });
    for (const r of ['TRUE OR ALARM(x)', 'FALSE AND OK(y)', 'TRUE']) silent(ca(r), 'pf-cloudwatch-composite-alarm-rule-syntax');
    fires(ca('TRUEISH(x)'), 'pf-cloudwatch-composite-alarm-rule-syntax');
    const ls = (key: string, value: string) => one('AWS::ElasticLoadBalancingV2::Listener', { LoadBalancerArn: 'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/a/1', Port: 80, Protocol: 'HTTP', DefaultActions: [{ Type: 'fixed-response', FixedResponseConfig: { StatusCode: '200' } }], ListenerAttributes: [{ Key: key, Value: value }] });
    silent(ls('routing.http.response.x_content_type_options.header_value', ''), 'pf-elbv2-listener-attr-x-content-type-options-value');
    silent(ls('routing.http.response.x_frame_options.header_value', ''), 'pf-elbv2-listener-attr-x-frame-options-value');
    fires(ls('routing.http.response.x_content_type_options.header_value', 'sniff'), 'pf-elbv2-listener-attr-x-content-type-options-value');
    const rts = (t: string) => one('AWS::Backup::RestoreTestingSelection', { RestoreTestingPlanName: 'p', RestoreTestingSelectionName: 's', IamRoleArn: 'arn:aws:iam::123456789012:role/r', ProtectedResourceType: t, ProtectedResourceArns: ['*'] });
    silent(rts('REDSHIFT'), 'pf-backup-restore-testing-selection-protected-resource-type');
    fires(rts('LAMBDA'), 'pf-backup-restore-testing-selection-protected-resource-type');
    // 2026-12-13 us-east-1: the API accepted the type case-insensitively (emulator-sweep triage)
    for (const t of ['Aurora', 'DynamoDB', 'ebs']) silent(rts(t), 'pf-backup-restore-testing-selection-protected-resource-type');
    const inst = (it: string, ssm: string) => one('AWS::EC2::Instance', { InstanceType: it, ImageId: `{{resolve:ssm:${ssm}}}` });
    silent(inst('p6e-gb200.36xlarge', '/aws/service/al2023/arm64'), 'pf-ec2-instance-ami-arch');
    fires(inst('p6e-gb200.36xlarge', '/aws/service/al2023/x86_64'), 'pf-ec2-instance-ami-arch');
  });

  test('VPC Lattice target group VpcIdentifier from a parameter without a default', () => {
    const tpl = (vpc: unknown) => ({ Parameters: { V: { Type: 'String' } }, Resources: { X: { Type: 'AWS::VpcLattice::TargetGroup', Properties: { Name: 't', Type: 'IP', Config: { Port: 80, Protocol: 'HTTP', VpcIdentifier: vpc } } } } });
    silent(tpl({ Ref: 'V' }), 'pf-vpclattice-tg-vpc-required');
    fires({ Resources: { X: { Type: 'AWS::VpcLattice::TargetGroup', Properties: { Name: 't', Type: 'IP', Config: { Port: 80, Protocol: 'HTTP' } } } } }, 'pf-vpclattice-tg-vpc-required');
  });

  test('a parameter without a default is unknown, not omitted', () => {
    const withParam = (Type: string, Properties: Record<string, unknown>) => ({ Parameters: { P: { Type: 'String' } }, Resources: { X: { Type, Properties } } });
    const P = { Ref: 'P' };
    silent(withParam('AWS::DynamoDB::Table', { KeySchema: [{ AttributeName: 'id', KeyType: 'HASH' }], AttributeDefinitions: [{ AttributeName: 'id', AttributeType: 'S' }], BillingMode: P }), 'pf-dynamodb-billing-throughput');
    fires(one('AWS::DynamoDB::Table', { KeySchema: [{ AttributeName: 'id', KeyType: 'HASH' }], AttributeDefinitions: [{ AttributeName: 'id', AttributeType: 'S' }] }), 'pf-dynamodb-billing-throughput');
    silent(withParam('AWS::SNS::Topic', { TopicName: 't.fifo', FifoTopic: P }), 'pf-sns-fifo-topic-name');
    silent(withParam('AWS::S3::Bucket', { WebsiteConfiguration: { IndexDocument: P, RoutingRules: [{ RedirectRule: { HostName: 'example.com' } }] } }), 'pf-s3-website-routing-rules-need-index');
    const rds = (p: Record<string, unknown>) => withParam('AWS::RDS::DBCluster', { Engine: 'aurora-postgresql', DatabaseInsightsMode: 'advanced', ...p });
    fires(rds({ PerformanceInsightsEnabled: false, PerformanceInsightsRetentionPeriod: P }), 'pf-rds-database-insights-advanced');
    fires(rds({ PerformanceInsightsEnabled: P, PerformanceInsightsRetentionPeriod: 7 }), 'pf-rds-database-insights-advanced');
    silent(rds({ PerformanceInsightsEnabled: P, PerformanceInsightsRetentionPeriod: 465 }), 'pf-rds-database-insights-advanced');
    const cat = (cp: Record<string, unknown>) => withParam('AWS::CodePipeline::CustomActionType', { Category: 'Build', Provider: 'p', Version: '1', InputArtifactDetails: { MinimumCount: 0, MaximumCount: 1 }, OutputArtifactDetails: { MinimumCount: 0, MaximumCount: 1 }, ConfigurationProperties: [{ Name: 'a', Key: true, Queryable: true, ...cp }] });
    fires(cat({ Secret: true, Required: P }), 'pf-codepipeline-cat-queryable-not-secret');
    fires(cat({ Secret: P, Required: false }), 'pf-codepipeline-cat-queryable-not-secret');
    silent(cat({ Secret: P, Required: true }), 'pf-codepipeline-cat-queryable-not-secret');
    const rec = (all: unknown) => ({ Parameters: { P: { Type: 'String', Default: 'false' } }, Resources: { X: { Type: 'AWS::Config::ConfigurationRecorder', Properties: { RoleARN: 'arn:aws:iam::123456789012:role/r', RecordingGroup: { AllSupported: all, RecordingStrategy: { UseOnly: 'ALL_SUPPORTED_RESOURCE_TYPES' } } } } } });
    fires(rec({ Ref: 'P' }), 'pf-config-recorder-strategy-all-supported-requires-all-supported');
    const recTrue = { ...rec({ Ref: 'P' }), Parameters: { P: { Type: 'String', Default: 'true' } } };
    silent(recTrue, 'pf-config-recorder-strategy-all-supported-requires-all-supported');
    silent(withParam('AWS::Cognito::UserPoolClient', { UserPoolId: 'p', EnablePropagateAdditionalUserContextData: true, GenerateSecret: P }), 'pf-cognito-propagate-context-requires-secret');
  });

  test('CloudFormation reference examples that the rules misread', () => {
    const perm = (LayerVersionArn: string) => one('AWS::Lambda::LayerVersionPermission', { Action: 'lambda:GetLayerVersion', LayerVersionArn, Principal: '*' });
    silent(perm('arn:aws:lambda:us-west-2:123456789012:layer:my-layer:1'), 'pf-lambda-layerperm-arn-version-suffix');
    fires(perm('arn:aws:lambda:us-west-2:123456789012:layer:my-layer'), 'pf-lambda-layerperm-arn-version-suffix');
    const pol = (SelectionCriteria: string) => one('AWS::Logs::AccountPolicy', { PolicyName: 'p', PolicyDocument: '{"Fields":["RequestId"]}', PolicyType: 'FIELD_INDEX_POLICY', Scope: 'ALL', SelectionCriteria });
    silent(pol('LogGroupNamePrefix="/aws/"'), 'pf-logs-account-policy-selection-criteria-prefix');
    silent(pol('LogGroupNamePrefix = "/aws/"'), 'pf-logs-account-policy-selection-criteria-prefix');
    fires(pol('LogGroupName NOT IN ["x"]'), 'pf-logs-account-policy-selection-criteria-prefix');
    const domain = (Iops: unknown) => one('AWS::OpenSearchService::Domain', { EngineVersion: 'OpenSearch_2.11', ClusterConfig: { InstanceType: 't3.small.search', InstanceCount: 1 }, EBSOptions: { EBSEnabled: true, VolumeType: 'gp2', VolumeSize: 10, Iops } });
    silent(domain('0'), 'pf-opensearch-ebs-iops-only-gp3-io1');
    silent(domain(0), 'pf-opensearch-ebs-iops-only-gp3-io1');
    fires(domain(3000), 'pf-opensearch-ebs-iops-only-gp3-io1');
  });

  test('EBS gp3a / io2a are left to the service', () => {
    const v = (p: Record<string, unknown>) => one('AWS::EC2::Volume', { AvailabilityZone: 'us-east-1a', Size: 100, ...p });
    for (const t of ['gp3a', 'io2a']) {
      silent(v({ VolumeType: t, Throughput: 500 }), 'pf-ec2-volume-throughput-type');
      silent(v({ VolumeType: t, Throughput: 500 }), 'pf-ec2-volume-iops');
      silent(v({ VolumeType: t, MultiAttachEnabled: true, Iops: 3000 }), 'pf-ec2-volume-multi-attach-type');
    }
    fires(v({ VolumeType: 'gp2', Throughput: 500 }), 'pf-ec2-volume-throughput-type');
    fires(v({ VolumeType: 'gp3', MultiAttachEnabled: true }), 'pf-ec2-volume-multi-attach-type');
  });

  test('Glue Flex on the Graviton variants of G.1X / G.2X is left to the service', () => {
    const job = (wt: string) => one('AWS::Glue::Job', { Role: 'arn:aws:iam::123456789012:role/r', Command: { Name: 'glueetl', ScriptLocation: 's3://b/s.py' }, GlueVersion: '5.0', ExecutionClass: 'FLEX', WorkerType: wt, NumberOfWorkers: 2 });
    for (const wt of ['G.1X.GRAVITON', 'G.2X.GRAVITON', 'G.1X']) silent(job(wt), 'pf-glue-job-flex-worker-type');
    fires(job('G.4X'), 'pf-glue-job-flex-worker-type');
  });

  test('rules narrowed to the kind they measured', () => {
    const cg = (g: string) => one('AWS::OpenSearchServerless::CollectionGroup', { Name: 'g', Generation: g, StandbyReplicas: 'ENABLED', CapacityLimits: { MaxIndexingCapacityInOcu: 3 } });
    fires(cg('NEXTGEN'), 'pf-aoss-collection-group-capacity-ocu-step');
    silent(cg('CLASSIC'), 'pf-aoss-collection-group-capacity-ocu-step');
    const ks = (et: string) => ({
      Resources: {
        K: { Type: 'AWS::KMS::Key', Properties: { KeySpec: 'RSA_2048', KeyUsage: 'ENCRYPT_DECRYPT', KeyPolicy: {} } },
        T: { Type: 'AWS::Cassandra::Table', Properties: { KeyspaceName: 'k', PartitionKeyColumns: [{ ColumnName: 'id', ColumnType: 'text' }], EncryptionSpecification: { EncryptionType: et, KmsKeyIdentifier: { Ref: 'K' } } } },
      },
    });
    fires(ks('CUSTOMER_MANAGED_KMS_KEY'), 'pf-cassandra-encryption-kms-key-symmetric');
    silent(ks('AWS_OWNED_KMS_KEY'), 'pf-cassandra-encryption-kms-key-symmetric');
    const cd = (t: string) => one('AWS::CloudFront::ContinuousDeploymentPolicy', { ContinuousDeploymentPolicyConfig: { Enabled: true, StagingDistributionDnsNames: ['d.cloudfront.net'], TrafficConfig: { Type: t, SingleHeaderConfig: { Header: 'x-my-header', Value: 'a' }, SingleWeightConfig: { Weight: 0.5 } } } });
    fires(cd('SingleHeader'), 'pf-cloudfront-continuous-deployment-header-prefix');
    silent(cd('SingleWeight'), 'pf-cloudfront-continuous-deployment-header-prefix');
    fires(cd('SingleWeight'), 'pf-cloudfront-continuous-deployment-weight-range');
    silent(cd('SingleHeader'), 'pf-cloudfront-continuous-deployment-weight-range');
  });

  test('API Gateway mutual TLS with an enhanced security policy', () => {
    const dn = (p: Record<string, unknown>) => one('AWS::ApiGateway::DomainName', { DomainName: 'a.example.com', RegionalCertificateArn: 'arn:aws:acm:us-east-1:123456789012:certificate/x', EndpointConfiguration: { Types: ['REGIONAL'] }, MutualTlsAuthentication: { TruststoreUri: 's3://b/ca.pem' }, ...p });
    silent(dn({ SecurityPolicy: 'SecurityPolicy_TLS13_1_3_2025_09', EndpointAccessMode: 'STRICT' }), 'pf-apigw-mutual-tls-security-policy');
    fires(dn({ SecurityPolicy: 'TLS_1_0' }), 'pf-apigw-mutual-tls-security-policy');
    fires(dn({}), 'pf-apigw-mutual-tls-security-policy');
  });
});

describe('Global Accelerator emulator sweep 2026-12-17', () => {
  const ids = (ds: Diagnostic[]) => ds.map((d) => d.ruleId);
  const fires = (tpl: unknown, id: string) => expect(ids(diagnoseTemplate(tpl))).toContain(id);
  const silent = (tpl: unknown, id: string) => expect(ids(diagnoseTemplate(tpl))).not.toContain(id);
  const acc = { Type: 'AWS::GlobalAccelerator::Accelerator', Properties: { Name: 'a', Enabled: false } };
  const lsn = (protocol: unknown, from = 80, to = 80) => ({
    Type: 'AWS::GlobalAccelerator::Listener',
    Properties: { AcceleratorArn: { Ref: 'Acc' }, Protocol: protocol, PortRanges: [{ FromPort: from, ToPort: to }] },
  });

  test('a TCP and a UDP listener may share a port; two of one protocol may not', () => {
    const id = 'pf-ga-listener-port-ranges-unique-per-accelerator';
    silent({ Resources: { Acc: acc, A: lsn('TCP'), B: lsn('UDP') } }, id);
    fires({ Resources: { Acc: acc, A: lsn('UDP'), B: lsn('UDP', 79, 80) } }, id);
    // 参照で決まる Protocol は比べない
    silent({ Parameters: { P: { Type: 'String' } }, Resources: { Acc: acc, A: lsn('TCP'), B: lsn({ Ref: 'P' }) } }, id);
  });
});

describe('route53profiles: emulator sweep 2026-12-17', () => {
  const R = 'us-east-1';
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const fires = (tpl: unknown, id: string) => expect(ids(diagnoseTemplate(tpl, R))).toContain(id);
  const silent = (tpl: unknown, id: string) => expect(ids(diagnoseTemplate(tpl, R))).not.toContain(id);
  const NS = 'AWS::Route53Profiles::';
  const ra = (p: Record<string, unknown>) => ({
    Resources: { X: { Type: `${NS}ProfileResourceAssociation`, Properties: { ProfileId: 'rp-0123456789abcdef', Name: 'r', ResourceArn: 'arn:aws:route53resolver:us-east-1:123456789012:firewall-rule-group/rslvr-frg-0123456789abcdef', ...p } } },
  });

  test('a literal Resolver query logging config ARN is a supported resource type', () => {
    silent(ra({ ResourceArn: 'arn:aws:route53resolver:us-east-1:123456789012:resolver-query-log-config/rqlc-0123456789abcdef' }), 'pf-route53profiles-profileresourceassociation-resourcearn-type');
    fires(ra({ ResourceArn: 'arn:aws:sns:us-east-1:123456789012:x' }), 'pf-route53profiles-profileresourceassociation-resourcearn-type');
  });

  test('ResourceProperties must parse as a JSON object, not only start with a brace', () => {
    fires(ra({ ResourceProperties: '{"priority": 101' }), 'pf-route53profiles-profileresourceassociation-resourceproperties-json');
    fires(ra({ ResourceProperties: '[]' }), 'pf-route53profiles-profileresourceassociation-resourceproperties-json');
    silent(ra({ ResourceProperties: ' {"priority": 101}' }), 'pf-route53profiles-profileresourceassociation-resourceproperties-json');
  });

  test('the association name rule covers ProfileAssociation too and leaves references alone', () => {
    const pa = (name: unknown) => ({ Resources: { X: { Type: `${NS}ProfileAssociation`, Properties: { ProfileId: 'rp-0123456789abcdef', ResourceId: 'vpc-0123456789abcdef0', Name: name } } } });
    fires(pa('a.b'), 'pf-route53profiles-association-name-format');
    fires(pa('123'), 'pf-route53profiles-association-name-format');
    silent(pa("a b's-c_1"), 'pf-route53profiles-association-name-format');
    silent(pa({ Ref: 'AWS::StackName' }), 'pf-route53profiles-association-name-format');
  });

  test('priority uniqueness is per VPC', () => {
    const two = (vpcB: string) => ({
      Resources: {
        A: { Type: `${NS}ProfileAssociation`, Properties: { ProfileId: 'rp-a', ResourceId: 'vpc-0123456789abcdef0', Name: 'a', Priority: 101 } },
        B: { Type: `${NS}ProfileAssociation`, Properties: { ProfileId: 'rp-b', ResourceId: vpcB, Name: 'b', Priority: 101 } },
      },
    });
    fires(two('vpc-0123456789abcdef0'), 'pf-route53profiles-profileassociation-priority-unique');
    silent(two('vpc-0123456789abcdef1'), 'pf-route53profiles-profileassociation-priority-unique');
  });
});

describe('AWS changes reviewed 2026-12-22', () => {
  const R = 'us-east-1';
  const ids = (ds: Diagnostic[]) => ds.filter((d) => d.source === 'CUSTOM').map((d) => d.ruleId);
  const fires = (tpl: unknown, id: string) => expect(ids(diagnoseTemplate(tpl, R))).toContain(id);
  const silent = (tpl: unknown, id: string) => expect(ids(diagnoseTemplate(tpl, R))).not.toContain(id);

  test('a subscription account policy may deliver to an OTLP endpoint instead of a DestinationArn', () => {
    const pol = (doc: Record<string, unknown>) => ({
      Resources: { P: { Type: 'AWS::Logs::AccountPolicy', Properties: { PolicyName: 'p', PolicyType: 'SUBSCRIPTION_FILTER_POLICY', PolicyDocument: JSON.stringify(doc) } } },
    });
    const id = 'pf-logs-account-policy-subscription-document';
    silent(pol({ OtlpDestination: { Endpoint: 'https://otlp.example.com', Authentication: { BearerToken: { SecretArn: 'arn:aws:secretsmanager:us-east-1:123456789012:secret:otlp-AbCdEf' } } }, FilterPattern: '' }), id);
    fires(pol({ FilterPattern: '' }), id);
  });


  test('a transit gateway flow log is not judged against the VPC field list', () => {
    const fl = (rt: string, id: string) => ({
      Resources: { F: { Type: 'AWS::EC2::FlowLog', Properties: { ResourceType: rt, ResourceId: id, LogDestinationType: 's3', LogDestination: 'arn:aws:s3:::b', LogFormat: '${tgw-id} ${packets-lost-no-route}' } } },
    });
    silent(fl('TransitGateway', 'tgw-0123456789abcdef0'), 'pf-ec2-flow-log-format-fields');
    fires(fl('VPC', 'vpc-0123456789abcdef0'), 'pf-ec2-flow-log-format-fields');
  });

  test('two unknown flow log fields are two findings, not a runtime error', () => {
    const tpl = { Resources: { F: { Type: 'AWS::EC2::FlowLog', Properties: { ResourceType: 'VPC', ResourceId: 'vpc-0123456789abcdef0', LogDestinationType: 's3', LogDestination: 'arn:aws:s3:::b', LogFormat: '${srcaddr} ${not-a-field} ${nor-this}' } } } };
    const ds = diagnoseTemplate(tpl, R);
    expect(ds.filter((d) => d.ruleId === 'pf-ec2-flow-log-format-fields')).toHaveLength(2);
    expect(ds.filter((d) => /error/i.test(String(d.ruleId)) && d.source !== 'CUSTOM')).toHaveLength(0);
  });
  test('mutual TLS is allowed on a Network Load Balancer TLS listener', () => {
    const tpl = (proto: string, lbType: string, n: number) => {
      const R2: Record<string, unknown> = {
        LB: { Type: 'AWS::ElasticLoadBalancingV2::LoadBalancer', Properties: { Type: lbType, Subnets: ['subnet-0123456789abcdef0', 'subnet-0123456789abcdef1'] } },
        TG: { Type: 'AWS::ElasticLoadBalancingV2::TargetGroup', Properties: { Protocol: 'TCP', Port: 80, VpcId: 'vpc-0123456789abcdef0' } },
        TS: { Type: 'AWS::ElasticLoadBalancingV2::TrustStore', Properties: { Name: 'ts', CaCertificatesBundleS3Bucket: 'b', CaCertificatesBundleS3Key: 'ca.pem' } },
      };
      for (let i = 0; i < n; i++) {
        R2[`L${i}`] = { Type: 'AWS::ElasticLoadBalancingV2::Listener', Properties: { LoadBalancerArn: { Ref: 'LB' }, Port: 443 + i, Protocol: proto, Certificates: [{ CertificateArn: 'arn:aws:acm:us-east-1:123456789012:certificate/0123abcd-0123-0123-0123-0123456789ab' }], MutualAuthentication: { Mode: 'verify', TrustStoreArn: { Ref: 'TS' } }, DefaultActions: [{ Type: 'forward', TargetGroupArn: { Ref: 'TG' } }] } };
      }
      return { Resources: R2 };
    };
    silent(tpl('TLS', 'network', 1), 'pf-elbv2-listener-mtls-https-only');
    fires(tpl('TCP', 'network', 1), 'pf-elbv2-listener-mtls-https-only');
    silent(tpl('TLS', 'network', 3), 'pf-elbv2-lb-mtls-verify-listener-max');
  });

  test('a private endpoint health check may target a private address', () => {
    const hc = (extra: Record<string, unknown>) => ({
      Resources: { HC: { Type: 'AWS::Route53::HealthCheck', Properties: { HealthCheckConfig: { Type: 'TCP', IPAddress: '10.61.0.10', Port: 80, ...extra } } } },
    });
    silent(hc({ EndpointType: 'PRIVATE', HealthCheckSourceId: 'hcs-0123456789' }), 'pf-route53-healthcheck-ipaddress-private-range');
    fires(hc({ EndpointType: 'PUBLIC' }), 'pf-route53-healthcheck-ipaddress-private-range');
    fires(hc({}), 'pf-route53-healthcheck-ipaddress-private-range');
  });
});
