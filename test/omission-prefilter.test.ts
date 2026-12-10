/**
 * 事前フィルタ予測器（scripts/omission-prefilter.ts）の単体テスト。
 * シャドー検査の集計分類も含む。実スキーマでの一致率は omission シャードの
 * シャドー集計（ジョブサマリ）が実測するもので、ここでは定義の境界だけを固定する。
 */
import {
  loadRequiredSchemas,
  newShadowTally,
  predictsRequiredRejection,
  recordShadow,
  RequiredSchemas,
} from '../scripts/omission-prefilter';

const schemas: RequiredSchemas = {
  'AWS::Example::Thing': {
    r: ['Name'],
    p: {
      Config: { r: ['Mode'], p: { Nested: { r: ['Deep'] } } },
      Items: { i: { r: ['Id'], p: { Sub: { r: ['Leaf'] } } } },
      FreeForm: {},
    },
  },
};

describe('predictsRequiredRejection', () => {
  test('top-level required property is predicted rejected', () => {
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Thing', 'Name')).toBe(true);
  });

  test('optional property is predicted pass', () => {
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Thing', 'Config')).toBe(false);
  });

  test('nested required property is predicted rejected', () => {
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Thing', 'Config.Mode')).toBe(true);
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Thing', 'Config.Nested.Deep')).toBe(true);
  });

  test('array element required property resolves through items', () => {
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Thing', 'Items.0.Id')).toBe(true);
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Thing', 'Items.0.Sub.Leaf')).toBe(true);
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Thing', 'Items.0.Sub')).toBe(false);
  });

  test('unresolvable positions fall to predicted pass', () => {
    // スキーマに無いプロパティ、自由形式マップの内側、マップに無いタイプ
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Thing', 'Nope')).toBe(false);
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Thing', 'FreeForm.Anything')).toBe(false);
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Missing', 'Name')).toBe(false);
    expect(predictsRequiredRejection(schemas, 'AWS::Example::Thing', 'Config.Mode.Deeper')).toBe(false);
  });

  test('the committed required map loads and covers known types', () => {
    const real = loadRequiredSchemas();
    expect(Object.keys(real).length).toBeGreaterThan(400);
    // DynamoDB Table の KeySchema は無条件必須（F3003 の実物確認済み）
    expect(predictsRequiredRejection(real, 'AWS::DynamoDB::Table', 'KeySchema')).toBe(true);
    // S3 Bucket にトップレベル必須は無い
    expect(predictsRequiredRejection(real, 'AWS::S3::Bucket', 'BucketName')).toBe(false);
  });
});

describe('recordShadow classification', () => {
  test('each outcome lands in exactly one bucket', () => {
    const tally = newShadowTally();
    recordShadow(tally, 'a', true, true, true, false); // agreeReject
    recordShadow(tally, 'b', true, true, false, false); // imprecise
    recordShadow(tally, 'c', true, false, false, false); // dangerous
    recordShadow(tally, 'd', true, false, false, true); // dangerous + claim
    recordShadow(tally, 'e', false, true, true, false); // safeMiss + F3003
    recordShadow(tally, 'f', false, true, false, false); // safeMiss (other)
    recordShadow(tally, 'g', false, false, false, true); // agreePass (claim)
    expect(tally.evaluated).toBe(7);
    expect(tally.predictedReject).toBe(4);
    expect(tally.agreeReject).toBe(1);
    expect(tally.imprecise).toBe(1);
    expect(tally.dangerous).toBe(2);
    expect(tally.dangerousClaim).toBe(1);
    expect(tally.dangerousClaimExamples).toEqual(['d']);
    expect(tally.safeMiss).toBe(2);
    expect(tally.safeMissF3003).toBe(1);
    expect(tally.agreePass).toBe(1);
  });
});
