// emulator-sweep の MediaTailor マッパー（scripts/emulator/mediatailor.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { MapperError } from '../scripts/emulator/family';
import { enumSiblings, mapResource, mediatailor, resolveValue, roundTripView, toApiInput } from '../scripts/emulator/mediatailor';

const NS = 'AWS::MediaTailor::';
const PC = { Name: 'p', AdDecisionServerUrl: 'https://example.com/ads', VideoContentSourceUrl: 'https://example.com/v' };
const OUT = [{ ManifestName: 'index', SourceGroup: 'hls', HlsPlaylistSettings: { ManifestWindowSeconds: 30 } }];

describe('emulator-sweep MediaTailor mapper', () => {
  test('a playback configuration: Tags become a map, HttpMethod becomes Method, LogConfiguration goes to ConfigureLogs', () => {
    const c = mapResource(`${NS}PlaybackConfiguration`, {
      ...PC,
      PersonalizationThresholdSeconds: '5',
      AdDecisionServerConfiguration: { HttpRequest: { HttpMethod: 'POST', Body: '{}', CompressRequest: 'GZIP', Headers: { a: 'b' } } },
      ConfigurationAliases: { 'player_params.x': { a: 'b' } },
      LogConfiguration: { PercentEnabled: 10, EnabledLoggingStrategies: ['VENDED_LOGS'] },
      Tags: [{ Key: 'k', Value: 'v' }],
    }, 'Pc');
    expect(c.kind).toBe('playback');
    expect(c.input.PersonalizationThresholdSeconds).toBe(5);
    expect(c.input.Tags).toEqual({ k: 'v' });
    expect((c.input.AdDecisionServerConfiguration as any).HttpRequest).toEqual({ Method: 'POST', Body: '{}', CompressRequest: 'GZIP', Headers: { a: 'b' } });
    expect(c.input.ConfigurationAliases).toEqual({ 'player_params.x': { a: 'b' } });
    expect('LogConfiguration' in c.input).toBe(false);
    expect(c.logs).toEqual({ PercentEnabled: 10, EnabledLoggingStrategies: ['VENDED_LOGS'], PlaybackConfigurationName: 'p' });
    expect(roundTripView(c).LogConfiguration).toEqual({ PercentEnabled: 10, EnabledLoggingStrategies: ['VENDED_LOGS'] });
  });

  test('a channel: LogConfiguration.LogTypes goes to ConfigureLogsForChannel', () => {
    const c = mapResource(`${NS}Channel`, { ChannelName: 'c', PlaybackMode: 'LOOP', Outputs: OUT, LogConfiguration: { LogTypes: ['AS_RUN'] } }, 'Ch');
    expect(c.input).toEqual({ ChannelName: 'c', PlaybackMode: 'LOOP', Outputs: OUT });
    expect(c.logs).toEqual({ ChannelName: 'c', LogTypes: ['AS_RUN'] });
  });

  test('unknown and read-only fields are mapper errors', () => {
    expect(() => mapResource(`${NS}PlaybackConfiguration`, { ...PC, Bogus: 1 }, 'P')).toThrow(MapperError);
    expect(() => mapResource(`${NS}PlaybackConfiguration`, { ...PC, HlsConfiguration: { ManifestEndpointPrefix: 'x' } }, 'P')).toThrow(/HlsConfiguration/);
    expect(() => mapResource(`${NS}PlaybackConfiguration`, { ...PC, DashConfiguration: { ManifestEndpointPrefix: 'x' } }, 'P')).toThrow(/ManifestEndpointPrefix/);
    // YieldOptimizationConfiguration は API にあるが CloudFormation に無い
    expect(() => mapResource(`${NS}PlaybackConfiguration`, { ...PC, YieldOptimizationConfiguration: {} }, 'P')).toThrow(MapperError);
    expect(() => mapResource(`${NS}Channel`, { ChannelName: 'c', PlaybackMode: 'LOOP', Outputs: [{ ...OUT[0], Nope: 1 }] }, 'C')).toThrow(/Nope/);
    expect(() => mapResource(`${NS}Channel`, { ChannelName: 'c', Tags: [{ Key: 'k' }] }, 'C')).toThrow(/Key\/Value/);
  });

  test('source locations and VOD sources are stand-ins; FillerSlate refs resolve to their names', () => {
    const api = toApiInput({
      Resources: {
        Sl: { Type: `${NS}SourceLocation`, Properties: { SourceLocationName: 'sl', HttpConfiguration: { BaseUrl: 'https://example.com' } } },
        Vod: { Type: `${NS}VodSource`, Properties: { SourceLocationName: { Ref: 'Sl' }, VodSourceName: 'vod', HttpPackageConfigurations: [] } },
        Ch: {
          Type: `${NS}Channel`,
          Properties: { ChannelName: 'c', PlaybackMode: 'LINEAR', Outputs: OUT, FillerSlate: { SourceLocationName: { Ref: 'Sl' }, VodSourceName: 'vod' } },
        },
        Pol: { Type: `${NS}ChannelPolicy`, Properties: { ChannelName: { Ref: 'Ch' }, Policy: { Version: '2012-10-17', Statement: [] } } },
      },
    });
    expect(api.calls.map((c) => c.logicalId)).toEqual(['Ch', 'Pol']);
    expect(api.calls[0].input.FillerSlate).toEqual({ SourceLocationName: 'sl', VodSourceName: 'vod' });
    expect(api.calls[1].input).toEqual({ ChannelName: 'c', Policy: '{"Version":"2012-10-17","Statement":[]}' });
    expect(() => toApiInput({ Resources: { B: { Type: 'AWS::S3::Bucket' }, Ch: { Type: `${NS}Channel`, Properties: { ChannelName: 'c' } } } })).toThrow(/unsupported resources/);
  });

  test('Fn::Join / Fn::Select / Fn::Split over AWS::StackId resolve; other intrinsics are mapper errors', () => {
    const id = { 'Fn::Join': ['_', ['cdkpf', { 'Fn::Select': [0, { 'Fn::Split': ['-', { 'Fn::Select': [2, { 'Fn::Split': ['/', { Ref: 'AWS::StackId' }] }] }] }] }]] };
    expect(resolveValue(id, {}, 'x')).toBe('cdkpf_0a1b2c3d');
    expect(resolveValue({ 'Fn::GetAtt': ['P', 'Arn'] }, { P: { Type: `${NS}PlaybackConfiguration`, Properties: PC } }, 'x'))
      .toBe('arn:aws:mediatailor:us-east-1:000000000000:playbackConfiguration/p');
    expect(() => resolveValue({ 'Fn::If': ['C', 'a', 'b'] }, {}, 'x')).toThrow(MapperError);
  });

  test('enum siblings come from the SDK enums', () => {
    expect(enumSiblings('PlaybackMode', 'LOOP')).toEqual(['LINEAR']);
    expect(enumSiblings('Mode', 'BEHIND_LIVE_EDGE').sort()).toEqual(['AFTER_LIVE_EDGE', 'OFF']);
  });

  test('every template of the MediaTailor rules maps', () => {
    const root = path.join(__dirname, '..', 'rules', 'mediatailor');
    let n = 0;
    for (const r of fs.readdirSync(root)) {
      for (const f of fs.readdirSync(path.join(root, r, 'templates'))) {
        expect(() => toApiInput(JSON.parse(fs.readFileSync(path.join(root, r, 'templates', f), 'utf8')))).not.toThrow();
        n++;
      }
    }
    expect(n).toBeGreaterThanOrEqual(8);
  });

  test('mutants change one aspect and start with the two controls', () => {
    const tpl = (o: unknown) => ({ Resources: { Ch: { Type: `${NS}Channel`, Properties: { ChannelName: 'c', PlaybackMode: 'LOOP', Outputs: o } } } });
    const pass = tpl(OUT);
    const fail = tpl([{ ...OUT[0], HlsPlaylistSettings: { ManifestWindowSeconds: 29 } }]);
    const ms = [...mediatailor.mutants('r', pass, fail)];
    expect(ms[0][0]).toBe('base-pass');
    expect(ms[1][0]).toBe('base-fail');
    expect(ms.filter(([k]) => k === 'enum').map(([, t]) => t.Resources.Ch.Properties.PlaybackMode)).toEqual(expect.arrayContaining(['LINEAR', 'loop', 'PF_OTHER_VALUE']));
    expect(ms.some(([k, t]) => k === 'add' && t.Resources.Ch.Properties.Tier === 'STANDARD')).toBe(true);
    expect(ms.some(([k, t]) => k === 'output' && t.Resources.Ch.Properties.Outputs[0].DashPlaylistSettings?.MinBufferTimeSeconds === 1)).toBe(true);
  });
});
