// emulator-sweep の S3 ライフサイクル マッパー（scripts/emulator/s3-lifecycle.ts）。エミュレータは要らない。
import { canonicalJson, MapperError, subsetMismatches } from '../scripts/emulator/family';
import { KNOWN_GAPS, mapLifecycle } from '../scripts/emulator/s3-lifecycle';

const rule0 = (r: Record<string, unknown>) => mapLifecycle({ Rules: [r] }).Rules[0] as any;

describe('emulator-sweep S3 lifecycle mapper', () => {
  test('singular Transition is merged into the Transitions list (first)', () => {
    const out = rule0({
      Id: 'r1',
      Status: 'Enabled',
      Transition: { StorageClass: 'GLACIER', TransitionInDays: 90 },
      Transitions: [{ StorageClass: 'STANDARD_IA', TransitionInDays: 30 }],
    });
    expect(out.Transitions.map((t: any) => t.StorageClass)).toEqual(['GLACIER', 'STANDARD_IA']);
  });

  test('several TagFilters become Filter.And.Tags', () => {
    const out = rule0({ Status: 'Enabled', ExpirationInDays: 30, TagFilters: [{ Key: 'env', Value: 'dev' }, { Key: 'team', Value: 'core' }] });
    expect(out.Filter).toEqual({ And: { Tags: [{ Key: 'env', Value: 'dev' }, { Key: 'team', Value: 'core' }] } });
    expect(out.Expiration).toEqual({ Days: 30 });
  });

  test('a single TagFilter alone becomes Filter.Tag', () => {
    expect(rule0({ Status: 'Enabled', ExpirationInDays: 30, TagFilters: [{ Key: 'env', Value: 'dev' }] }).Filter)
      .toEqual({ Tag: { Key: 'env', Value: 'dev' } });
  });

  test('Prefix + a single TagFilter becomes Filter.And{Prefix, Tags:[...]}, never And{Tag} (prototype bug)', () => {
    const out = rule0({
      Status: 'Enabled',
      Prefix: 'uploads/',
      TagFilters: [{ Key: 'env', Value: 'dev' }],
      AbortIncompleteMultipartUpload: { DaysAfterInitiation: 7 },
    });
    expect(out.Filter).toEqual({ And: { Prefix: 'uploads/', Tags: [{ Key: 'env', Value: 'dev' }] } });
    expect(out.Filter.And).not.toHaveProperty('Tag');
  });

  test('size filters are integers inside And', () => {
    const out = rule0({ Status: 'Enabled', ExpirationInDays: 30, ObjectSizeGreaterThan: '1000', ObjectSizeLessThan: '2000' });
    expect(out.Filter).toEqual({ And: { ObjectSizeGreaterThan: 1000, ObjectSizeLessThan: 2000 } });
  });

  test('no filter at all is Filter.Prefix ""', () => {
    expect(rule0({ Status: 'Enabled', ExpirationInDays: 30 }).Filter).toEqual({ Prefix: '' });
  });

  test('dates become Date objects and canonicalize to second-precision UTC', () => {
    const out = rule0({ Status: 'Enabled', ExpiredObjectDeleteMarker: true, ExpirationDate: '2030-01-01T09:00:00+09:00' });
    expect(out.Expiration.ExpiredObjectDeleteMarker).toBe(true);
    expect(out.Expiration.Date).toBeInstanceOf(Date);
    expect((canonicalJson(out) as any).Expiration.Date).toBe('2030-01-01T00:00:00Z');
  });

  test('noncurrent transitions use NoncurrentDays', () => {
    const out = rule0({ Status: 'Enabled', NoncurrentVersionTransitions: [{ StorageClass: 'GLACIER', TransitionInDays: 30 }] });
    expect(out.NoncurrentVersionTransitions).toEqual([{ StorageClass: 'GLACIER', NoncurrentDays: 30 }]);
  });

  test('unknown fields, intrinsics and non-integer numbers are errors, never dropped', () => {
    expect(() => rule0({ Status: 'Enabled', ExpirationInDays: 30, Foo: 1 })).toThrow(MapperError);
    expect(() => rule0({ Status: 'Enabled', Transitions: [{ StorageClass: 'GLACIER', TransitionInDays: 30, X: 1 }] })).toThrow(MapperError);
    expect(() => rule0({ Status: 'Enabled', ExpirationInDays: { Ref: 'Days' } })).toThrow(MapperError);
    expect(() => rule0({ Status: 'Enabled', ExpirationInDays: 30, ObjectSizeGreaterThan: 'abc' })).toThrow(MapperError);
    expect(() => rule0({ Status: 'Enabled', Transitions: [{ StorageClass: 'GLACIER' }] })).toThrow(MapperError);
    expect(() => mapLifecycle({ Rules: [], TransitionDefaultMinimumObjectSize: 'all_storage_classes_128K' })).toThrow(MapperError);
  });

  test('round-trip subset check ignores extra defaults in the Get response', () => {
    const submitted = canonicalJson(mapLifecycle({ Rules: [{ Id: 'r1', Status: 'Enabled', ExpirationInDays: 30 }] }));
    const returned = canonicalJson({ Rules: [{ ID: 'r1', Status: 'Enabled', Expiration: { Days: 30 }, Filter: { Prefix: '' }, ExtraDefault: 1 }] });
    expect(subsetMismatches(submitted, returned)).toEqual([]);
    expect(subsetMismatches(submitted, canonicalJson({ Rules: [{ ID: 'r1', Status: 'Enabled', Filter: { Prefix: '' } }] })))
      .toEqual(['Rules.[0].Expiration: missing in Get response']);
  });

  test('the ExpiredObjectDeleteMarker:false known gap matches only that shape', () => {
    const gap = KNOWN_GAPS.find((g) => g.id === 's3-lifecycle-expired-object-delete-marker-false')!;
    const malformed = { outcome: 'rejected' as const, errorCode: 'MalformedXML' };
    const api = (r: Record<string, unknown>) => canonicalJson(mapLifecycle({ Rules: [r] }));
    expect(gap.matches(api({ Status: 'Enabled', ExpiredObjectDeleteMarker: false, ExpirationInDays: 30 }), malformed)).toBe(true);
    expect(gap.matches(api({ Status: 'Enabled', ExpiredObjectDeleteMarker: false, ExpirationDate: '2030-01-01T00:00:00Z' }), malformed)).toBe(true);
    expect(gap.matches(api({ Status: 'Enabled', ExpiredObjectDeleteMarker: true, ExpirationInDays: 30 }), malformed)).toBe(false);
    expect(gap.matches(api({ Status: 'Enabled', ExpiredObjectDeleteMarker: false, ExpirationInDays: 30 }), { outcome: 'rejected', errorCode: 'InvalidArgument' })).toBe(false);
  });
});
