// emulator-sweep の ACM マッパー（scripts/emulator/acm.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import { acmFamily, fqdn, roundTripView, toApiInput } from '../scripts/emulator/acm';
import { MapperError } from '../scripts/emulator/family';

const CERT = 'AWS::CertificateManager::Certificate';
const t = (resources: Record<string, unknown>) => ({ Resources: resources });

describe('emulator-sweep ACM mapper', () => {
  test('a certificate maps to RequestCertificate; the two option properties move into Options', () => {
    const m = toApiInput(t({
      C: {
        Type: CERT,
        Properties: {
          DomainName: 'a.example.com',
          SubjectAlternativeNames: ['b.example.com'],
          ValidationMethod: 'DNS',
          KeyAlgorithm: 'EC_prime256v1',
          CertificateTransparencyLoggingPreference: 'DISABLED',
          CertificateExport: 'ENABLED',
          CertificateAuthorityArn: 'arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/x',
          Tags: [{ Key: 'k', Value: 'v' }],
        },
      },
    }));
    expect(m).toEqual([{
      kind: 'certificate',
      id: 'C',
      input: {
        DomainName: 'a.example.com',
        SubjectAlternativeNames: ['b.example.com'],
        ValidationMethod: 'DNS',
        KeyAlgorithm: 'EC_prime256v1',
        Options: { CertificateTransparencyLoggingPreference: 'DISABLED', Export: 'ENABLED' },
        CertificateAuthorityArn: 'arn:aws:acm-pca:us-east-1:000000000000:certificate-authority/x',
        Tags: [{ Key: 'k', Value: 'v' }],
      },
    }]);
  });

  test('DomainValidationOptions: ValidationDomain entries are sent, HostedZoneId entries are the handler\'s own, both is a mapper error', () => {
    const c = (dvo: unknown[]) => t({ C: { Type: CERT, Properties: { DomainName: 'a.example.com', DomainValidationOptions: dvo } } });
    expect(toApiInput(c([{ DomainName: 'a.example.com', HostedZoneId: 'Z1' }]))[0].input).toEqual({ DomainName: 'a.example.com' });
    expect(toApiInput(c([{ DomainName: 'a.example.com', ValidationDomain: 'example.com' }, { DomainName: 'x', HostedZoneId: 'Z1' }]))[0].input.DomainValidationOptions)
      .toEqual([{ DomainName: 'a.example.com', ValidationDomain: 'example.com' }]);
    expect(toApiInput(c([{ DomainName: 'a.example.com' }]))[0].input.DomainValidationOptions).toEqual([{ DomainName: 'a.example.com' }]);
    expect(() => toApiInput(c([{ DomainName: 'a.example.com', ValidationDomain: 'example.com', HostedZoneId: 'Z1' }]))).toThrow(MapperError);
  });

  test('an Account maps to PutAccountConfiguration', () => {
    expect(toApiInput(t({ A: { Type: 'AWS::CertificateManager::Account', Properties: { ExpiryEventsConfiguration: { DaysBeforeExpiry: 30 } } } })))
      .toEqual([{ kind: 'account', id: 'A', input: { ExpiryEvents: { DaysBeforeExpiry: 30 } } }]);
  });

  test('unknown fields, read-only fields, intrinsics and other resources are mapper errors', () => {
    const c = (p: Record<string, unknown>) => t({ C: { Type: CERT, Properties: { DomainName: 'a.example.com', ...p } } });
    expect(() => toApiInput(c({ CertificateArn: 'x' }))).toThrow(MapperError);
    expect(() => toApiInput(c({ Bogus: 1 }))).toThrow(MapperError);
    expect(() => toApiInput(c({ DomainName: { Ref: 'D' } }))).toThrow(MapperError);
    expect(() => toApiInput(c({ Tags: [{ Key: 'k', Value: 'v', X: 1 }] }))).toThrow(MapperError);
    expect(() => toApiInput(c({ DomainValidationOptions: [{ DomainName: 'a', Extra: 1 }] }))).toThrow(MapperError);
    expect(() => toApiInput({ Resources: { ...c({}).Resources, Z: { Type: 'AWS::Route53::HostedZone' } } })).toThrow(MapperError);
  });

  test('the round trip folds the domain into the SANs and spells the key algorithm as DescribeCertificate does', () => {
    expect(roundTripView({ DomainName: 'a', SubjectAlternativeNames: ['b', 'a'], KeyAlgorithm: 'EC_prime256v1', Tags: [{ Key: 'k', Value: 'v' }] }))
      .toEqual({ DomainName: 'a', SubjectAlternativeNames: ['a', 'b'], KeyAlgorithm: 'EC-prime256v1', Tags: ['k=v'] });
  });

  test('fqdn builds names of exact length with labels of at most 63 characters', () => {
    for (const n of [63, 64, 65, 76, 140, 253, 254]) {
      const d = fqdn(n);
      expect(d).toHaveLength(n);
      expect(d.split('.').every((l) => l.length >= 1 && l.length <= 63)).toBe(true);
    }
  });

  test('mutants of every rule pass template map without errors other than MapperError, and the selection is the ACM rules', () => {
    const root = path.join(__dirname, '..', 'rules', 'acm');
    const ids = fs.readdirSync(root).filter((d) => d.startsWith('pf-'));
    expect(acmFamily.selectRules([...ids, 'pf-sns-x'])).toEqual([...ids].sort());
    for (const id of ids) {
      const read = (k: string) => JSON.parse(fs.readFileSync(path.join(root, id, 'templates', `${k}.template.json`), 'utf8'));
      const pass = read('pass');
      expect(() => toApiInput(pass)).not.toThrow();
      let n = 0;
      for (const [, m] of acmFamily.mutants(id, pass, read('fail'))) {
        try { toApiInput(m); n++; } catch (e) { if (!(e instanceof MapperError)) throw e; }
      }
      expect(n).toBeGreaterThan(50);
    }
  });
});
