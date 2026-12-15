// emulator-sweep の MediaConvert マッパー（scripts/emulator/mediaconvert.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import {
  enumSiblings, mapResource, mediaconvert, resolveValue, roundTripView, structAt, toApiInput,
} from '../scripts/emulator/mediaconvert';

const NS = 'AWS::MediaConvert::';
const SETTINGS = {
  OutputGroups: [{
    OutputGroupSettings: { Type: 'FILE_GROUP_SETTINGS', FileGroupSettings: { Destination: 's3://b/out/' } },
    Outputs: [{
      ContainerSettings: { Container: 'MP4' },
      VideoDescription: { Width: '1280', CodecSettings: { Codec: 'H_264', H264Settings: { RateControlMode: 'QVBR', MaxBitrate: 5000000 } } },
    }],
  }],
  Inputs: [{ AudioSelectors: { 'Audio Selector 1': { DefaultSelection: 'DEFAULT' } } }],
};

describe('emulator-sweep MediaConvert mapper', () => {
  test('SettingsJson becomes Settings, numbers are typed, named maps keep their keys', () => {
    const c = mapResource(`${NS}JobTemplate`, { Name: 't', SettingsJson: SETTINGS, Priority: '5', Tags: { k: 'v' } }, 'Jt');
    expect(c.kind).toBe('jobtemplate');
    expect(c.input.Name).toBe('t');
    expect(c.input.Priority).toBe(5);
    expect(c.input.Tags).toEqual({ k: 'v' });
    const s = c.input.Settings as any;
    expect(s.OutputGroups[0].Outputs[0].VideoDescription.Width).toBe(1280);
    expect(s.Inputs[0].AudioSelectors['Audio Selector 1']).toEqual({ DefaultSelection: 'DEFAULT' });
    expect('SettingsJson' in c.input).toBe(false);
  });

  test('unknown fields are mapper errors, at the top and deep in the settings', () => {
    expect(() => mapResource(`${NS}Preset`, { SettingsJson: {}, Bogus: 1 }, 'P')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Preset`, { SettingsJson: { ContainerSettings: { Container: 'MP4', Nope: 1 } } }, 'P'))
      .toThrow(/unhandled fields in P\.Settings\.ContainerSettings: Nope/);
    // ReservationPlanSettings は API にあるが CloudFormation に無い
    expect(() => mapResource(`${NS}Queue`, { ReservationPlanSettings: {} }, 'Q')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Queue`, { Name: 'q', ConcurrentJobs: 'x' }, 'Q')).toThrow(/not a number/);
  });

  test('a generated name where the template writes none; queues first, then presets, then job templates', () => {
    const api = toApiInput({
      Resources: {
        A: { Type: `${NS}JobTemplate`, Properties: { SettingsJson: SETTINGS, Queue: { Ref: 'Q' } } },
        B: { Type: `${NS}Preset`, Properties: { Name: 'p', SettingsJson: { ContainerSettings: { Container: 'MP4' } } } },
        Q: { Type: `${NS}Queue`, Properties: { Name: 'q1' } },
      },
    });
    expect(api.calls.map((c) => c.logicalId)).toEqual(['Q', 'B', 'A']);
    expect(api.calls[2].input.Name).toBe('cdkpf-a-gen');
    expect(api.calls[2].input.Queue).toBe('q1');
  });

  test('Fn::Sub and Fn::GetAtt resolve against the emulator account; other resources are mapper errors', () => {
    const resources = { Q: { Type: `${NS}Queue`, Properties: { Name: 'q1' } } };
    expect(resolveValue({ 'Fn::Sub': 'arn:aws:mediaconvert:${AWS::Region}:${AWS::AccountId}:queues/Default' }, resources, 'x'))
      .toBe('arn:aws:mediaconvert:us-east-1:000000000000:queues/Default');
    expect(resolveValue({ 'Fn::GetAtt': ['Q', 'Arn'] }, resources, 'x')).toBe('arn:aws:mediaconvert:us-east-1:000000000000:queues/q1');
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' }, Q: resources.Q } })).toThrow(/unsupported resources/);
    expect(() => resolveValue({ 'Fn::Join': ['', []] }, resources, 'x')).toThrow(MapperError);
  });

  test('the round trip leaves out the queue, which comes back as an ARN', () => {
    const c = mapResource(`${NS}JobTemplate`, { Name: 't', SettingsJson: SETTINGS, Queue: 'Default', HopDestinations: [{ Queue: 'Default', WaitMinutes: 5 }] }, 'Jt');
    const v = roundTripView(c);
    expect(v.Queue).toBeUndefined();
    expect(v.HopDestinations).toEqual([{ WaitMinutes: 5 }]);
  });

  test('enum siblings come from the SDK enum of the owning structure', () => {
    const audio = ['SettingsJson', 'OutputGroups', 0, 'Outputs', 0, 'AudioDescriptions', 0, 'CodecSettings', 'Codec'];
    expect(structAt('jobtemplate', audio)).toBe('AudioCodecSettings');
    expect(enumSiblings('Codec', 'AudioCodecSettings', 'AAC')).toEqual(expect.arrayContaining(['MP3', 'AC3']));
    expect(enumSiblings('Codec', 'AudioCodecSettings', 'AAC')).not.toContain('H_264');
    const rc = ['SettingsJson', 'VideoDescription', 'CodecSettings', 'H264Settings', 'RateControlMode'];
    expect(structAt('preset', rc)).toBe('H264Settings');
    expect(enumSiblings('RateControlMode', 'H264Settings', 'QVBR').sort()).toEqual(['CBR', 'VBR']);
  });

  test('every template of the MediaConvert rules maps', () => {
    const root = path.join(__dirname, '..', 'rules', 'mediaconvert');
    let n = 0;
    for (const r of fs.readdirSync(root)) {
      for (const f of fs.readdirSync(path.join(root, r, 'templates'))) {
        expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(root, r, 'templates', f), 'utf8')))).not.toThrow();
        n++;
      }
    }
    expect(n).toBeGreaterThan(90);
  });

  test('mutants change one aspect and start with the two controls', () => {
    const tpl = (s: unknown) => ({ Resources: { Mc: { Type: `${NS}Preset`, Properties: { Name: 'p', SettingsJson: s } } } });
    const pass = tpl({ ContainerSettings: { Container: 'MP4' } });
    const fail = tpl({ ContainerSettings: { Container: 'MP4X' } });
    const ms = [...mediaconvert.mutants('r', pass, fail)];
    expect(ms[0][0]).toBe('base-pass');
    expect(ms[1][0]).toBe('base-fail');
    const containers = ms.filter(([k]) => k === 'enum').map(([, t]) => t.Resources.Mc.Properties.SettingsJson.ContainerSettings.Container);
    expect(containers).toEqual(expect.arrayContaining(['MOV', 'M2TS', 'mp4', 'PF_OTHER_VALUE']));
    expect(ms.some(([k, t]) => k === 'add' && t.Resources.Mc.Properties.Category === 'c')).toBe(true);
  });
});
