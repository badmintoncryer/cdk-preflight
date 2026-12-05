import { checkClaims, claimKey, VariantClaim } from '../scripts/variant-sweep';

const claim = (to: string, from = 'HTTP'): VariantClaim => ({ rule: 'pf-x', type: 'AWS::X::Y', path: 'ProtocolType', from, to });

describe('variant sweep gate', () => {
  test('a claim neither frozen nor declared fails, a frozen or declared one passes', () => {
    const baseline = new Set([claimKey(claim('WEBSOCKET'))]);
    const declared = new Set(['pf-x\tProtocolType\tTCP']);
    const { over } = checkClaims([claim('WEBSOCKET'), claim('TCP'), claim('UDP')], new Set(['pf-x']), baseline, declared);
    expect(over.map((c) => c.to)).toEqual(['UDP']);
  });

  test('a frozen claim from another fail value does not cover the new one', () => {
    const baseline = new Set([claimKey(claim('WEBSOCKET'))]);
    const { over } = checkClaims([claim('WEBSOCKET', 'TCP')], new Set(['pf-x']), baseline, new Set());
    expect(over).toHaveLength(1);
  });

  test('frozen lines of a measured rule that no longer appear are stale; unmeasured rules are left alone', () => {
    const baseline = new Set([claimKey(claim('WEBSOCKET')), 'pf-other\tA\tB\tC']);
    const { stale } = checkClaims([], new Set(['pf-x']), baseline, new Set());
    expect(stale).toEqual([claimKey(claim('WEBSOCKET'))]);
  });
});
