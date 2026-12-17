// emulator-sweep の Amazon SES マッパー（scripts/emulator/ses.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';
import { generatedName, mapResource, roundTripView, ses, sortSets, toApiInput } from '../scripts/emulator/ses';

const NS = 'AWS::SES::';

describe('emulator-sweep SES mapper', () => {
  test('a configuration set keeps its options in API spelling, the name moves to ConfigurationSetName', () => {
    expect(mapResource(`${NS}ConfigurationSet`, {
      Name: 'cs',
      DeliveryOptions: { TlsPolicy: 'REQUIRE', MaxDeliverySeconds: '300' },
      ReputationOptions: { ReputationMetricsEnabled: 'true' },
      SuppressionOptions: { SuppressedReasons: ['BOUNCE'], ValidationOptions: { ConditionThreshold: { ConditionThresholdEnabled: 'ENABLED' } } },
      VdmOptions: { DashboardOptions: { EngagementMetrics: 'ENABLED' } },
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'CS').input).toEqual({
      ConfigurationSetName: 'cs',
      DeliveryOptions: { TlsPolicy: 'REQUIRE', MaxDeliverySeconds: 300 },
      ReputationOptions: { ReputationMetricsEnabled: true },
      SuppressionOptions: { SuppressedReasons: ['BOUNCE'], ValidationOptions: { ConditionThreshold: { ConditionThresholdEnabled: 'ENABLED' } } },
      VdmOptions: { DashboardOptions: { EngagementMetrics: 'ENABLED' } },
      Tags: [{ Key: 'k', Value: 'v' }],
    });
    expect(mapResource(`${NS}ConfigurationSet`, undefined, 'CS').input).toEqual({ ConfigurationSetName: generatedName('CS') });
    expect(generatedName('Some.Logical-Id')).toMatch(/^[a-zA-Z0-9_-]{1,64}$/);
    expect(() => mapResource(`${NS}ConfigurationSet`, { Bogus: 1 }, 'CS')).toThrow(MapperError);
  });

  test('an event destination renames the ARN fields and turns the v1 event names into v2 ones', () => {
    expect(mapResource(`${NS}ConfigurationSetEventDestination`, {
      ConfigurationSetName: 'cs',
      EventDestination: {
        Name: 'ed',
        Enabled: true,
        MatchingEventTypes: ['send', 'renderingFailure', 'BOUNCE', 'Bogus'],
        SnsDestination: { TopicARN: 'arn:t' },
        KinesisFirehoseDestination: { IAMRoleARN: 'arn:r', DeliveryStreamARN: 'arn:s' },
        CloudWatchDestination: { DimensionConfigurations: [{ DimensionName: 'd', DimensionValueSource: 'messageTag', DefaultDimensionValue: 'v' }] },
      },
    }, 'ED').input).toEqual({
      ConfigurationSetName: 'cs',
      EventDestinationName: 'ed',
      EventDestination: {
        Enabled: true,
        MatchingEventTypes: ['SEND', 'RENDERING_FAILURE', 'BOUNCE', 'Bogus'],
        SnsDestination: { TopicArn: 'arn:t' },
        KinesisFirehoseDestination: { IamRoleArn: 'arn:r', DeliveryStreamArn: 'arn:s' },
        CloudWatchDestination: { DimensionConfigurations: [{ DimensionName: 'd', DimensionValueSource: 'MESSAGE_TAG', DefaultDimensionValue: 'v' }] },
      },
    });
    expect(() => mapResource(`${NS}ConfigurationSetEventDestination`, { ConfigurationSetName: 'cs', EventDestination: { SnsDestination: { TopicArn: 'x' } } }, 'ED')).toThrow(MapperError);
  });

  test('an email identity splits into the create call and the Put* follow-ups', () => {
    const c = mapResource(`${NS}EmailIdentity`, {
      EmailIdentity: 'example.com',
      ConfigurationSetAttributes: { ConfigurationSetName: 'cs' },
      DkimSigningAttributes: { NextSigningKeyLength: 'RSA_2048_BIT' },
      DkimAttributes: { SigningEnabled: false },
      MailFromAttributes: { MailFromDomain: 'mail.example.com', BehaviorOnMxFailure: 'REJECT_MESSAGE' },
      FeedbackAttributes: { EmailForwardingEnabled: 'false' },
    }, 'I');
    expect(c.input).toEqual({ EmailIdentity: 'example.com', ConfigurationSetName: 'cs', DkimSigningAttributes: { NextSigningKeyLength: 'RSA_2048_BIT' } });
    expect(c.followUps).toEqual({
      dkim: { SigningEnabled: false },
      mailFrom: { MailFromDomain: 'mail.example.com', BehaviorOnMxFailure: 'REJECT_MESSAGE' },
      feedback: { EmailForwardingEnabled: false },
    });
    // 読み取り専用の属性は写さない
    expect(() => mapResource(`${NS}EmailIdentity`, { EmailIdentity: 'example.com', DkimDNSTokenName1: 'x' }, 'I')).toThrow(MapperError);
    expect(roundTripView('emailidentity', c.input, c.followUps)).toEqual({
      ConfigurationSetName: 'cs',
      DkimAttributes: { SigningEnabled: false },
      MailFromAttributes: { MailFromDomain: 'mail.example.com', BehaviorOnMxFailure: 'REJECT_MESSAGE' },
      FeedbackForwardingStatus: false,
    });
  });

  test('a template becomes CreateEmailTemplate content, receipt rules and filters keep the v1 shapes', () => {
    expect(mapResource(`${NS}Template`, { Template: { TemplateName: 't', SubjectPart: 's', TextPart: 'x' } }, 'T').input)
      .toEqual({ TemplateName: 't', TemplateContent: { Subject: 's', Text: 'x' } });
    expect(mapResource(`${NS}ReceiptRule`, {
      RuleSetName: 'rs',
      After: 'r0',
      Rule: { Name: 'r1', Enabled: true, Actions: [{ BounceAction: { Sender: 'a@example.com', SmtpReplyCode: 550, Message: 'm', StatusCode: '5.1.1' } }] },
    }, 'R').input).toEqual({
      RuleSetName: 'rs',
      After: 'r0',
      Rule: { Name: 'r1', Enabled: true, Actions: [{ BounceAction: { Sender: 'a@example.com', SmtpReplyCode: '550', Message: 'm', StatusCode: '5.1.1' } }] },
    });
    expect(mapResource(`${NS}ReceiptFilter`, { Filter: { IpFilter: { Policy: 'Block', Cidr: '10.0.0.0/8' } } }, 'F').input)
      .toEqual({ Filter: { Name: generatedName('F'), IpFilter: { Policy: 'Block', Cidr: '10.0.0.0/8' } } });
    expect(() => mapResource(`${NS}ReceiptRule`, { RuleSetName: 'rs', Rule: { Actions: [{ BogusAction: {} }] } }, 'R')).toThrow(MapperError);
    expect(() => mapResource(`${NS}VdmAttributes`, {}, 'V')).toThrow(MapperError);
  });

  test('references resolve to names and ARNs, and resources are created in dependency order', () => {
    const input = toApiInput({
      Resources: {
        RR2: { Type: `${NS}ReceiptRule`, Properties: { RuleSetName: { Ref: 'RS' }, After: { Ref: 'RR1' }, Rule: { Name: 'b' } } },
        RR1: { Type: `${NS}ReceiptRule`, Properties: { RuleSetName: { Ref: 'RS' }, Rule: { Name: 'a' } } },
        RS: { Type: `${NS}ReceiptRuleSet`, Properties: {} },
        ED: {
          Type: `${NS}ConfigurationSetEventDestination`,
          DependsOn: 'P',
          Properties: { ConfigurationSetName: { Ref: 'CS' }, EventDestination: { MatchingEventTypes: ['send'], SnsDestination: { TopicARN: { Ref: 'T' } } } },
        },
        ED2: {
          Type: `${NS}ConfigurationSetEventDestination`,
          Properties: {
            ConfigurationSetName: { Ref: 'CS' },
            EventDestination: { MatchingEventTypes: ['SEND'], EventBridgeDestination: { EventBusArn: { 'Fn::Sub': 'arn:${AWS::Partition}:events:${AWS::Region}:${AWS::AccountId}:event-bus/default' } } },
          },
        },
        CS: { Type: `${NS}ConfigurationSet` },
        T: { Type: 'AWS::SNS::Topic', Properties: { KmsMasterKeyId: 'alias/aws/sns' } },
        P: { Type: 'AWS::SNS::TopicPolicy', Properties: { Topics: [{ Ref: 'T' }], PolicyDocument: { Version: '2012-10-17', Statement: [] } } },
        B: { Type: 'AWS::Events::EventBus', Properties: { Name: 'bus' } },
      },
    });
    expect(input.calls.map((c) => c.logicalId)).toEqual(['CS', 'RS', 'RR1', 'RR2', 'ED', 'ED2']);
    const t = `arn:aws:sns:us-east-1:000000000000:${generatedName('T')}`;
    expect(input.topics).toEqual([{ logicalId: 'T', name: generatedName('T'), attributes: { KmsMasterKeyId: 'alias/aws/sns' } }]);
    expect(input.topicPolicies[0].topicArns).toEqual([t]);
    expect(input.buses).toEqual([{ logicalId: 'B', name: 'bus' }]);
    expect(input.calls[3].input).toMatchObject({ RuleSetName: generatedName('RS'), After: 'a' });
    expect(input.calls[4].input.EventDestination.SnsDestination).toEqual({ TopicArn: t });
    expect(input.calls[5].input.EventDestination.EventBridgeDestination).toEqual({ EventBusArn: 'arn:aws:events:us-east-1:000000000000:event-bus/default' });
    expect(() => toApiInput({ Resources: { R: { Type: `${NS}ReceiptRuleSet`, Properties: { RuleSetName: { Ref: 'Missing' } } } } })).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { L: { Type: 'AWS::Lambda::Function', Properties: {} } } })).toThrow(MapperError);
  });

  test('round-trip view ignores the order of the event types', () => {
    const sent = { ConfigurationSetName: 'cs', EventDestinationName: 'ed', EventDestination: { MatchingEventTypes: ['SEND', 'DELIVERY'], SnsDestination: { TopicArn: 'a' } } };
    const got = { Name: 'ed', Enabled: false, MatchingEventTypes: ['DELIVERY', 'SEND'], SnsDestination: { TopicArn: 'a' } };
    expect(subsetMismatches(canonicalJson(roundTripView('eventdestination', sent)), canonicalJson(sortSets(got)))).toEqual([]);
  });

  test('every rule fixture maps, and the mutants stay mappable or fail with MapperError only', () => {
    const dir = path.join(__dirname, '..', 'rules', 'ses');
    const ids = fs.readdirSync(dir).filter((d) => d.startsWith('pf-ses-'));
    expect(ses.selectRules(ids)).toEqual([...ids].sort());
    for (const id of ids) {
      const tdir = path.join(dir, id, 'templates');
      const pass = JSON.parse(fs.readFileSync(path.join(tdir, 'pass.template.json'), 'utf8'));
      const fail = JSON.parse(fs.readFileSync(path.join(tdir, 'fail.template.json'), 'utf8'));
      for (const f of fs.readdirSync(tdir)) expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(tdir, f), 'utf8')))).not.toThrow();
      let n = 0;
      for (const [, m] of ses.mutants(id, pass, fail)) {
        n++;
        try { toApiInput(m); } catch (e) { expect(e).toBeInstanceOf(MapperError); }
      }
      expect(n).toBeGreaterThanOrEqual(10);
    }
  });
});
