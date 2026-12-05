import { blockCount, checkAgainst, keepOnly, warnBlocks } from '../scripts/branch-sweep';

const rego = `package cdk_preflight

violation contains make_diag_full("pf-x", "ERROR", name, "A", "a", "f", "u") if {
	name := "A"
}

violation contains make_diag_full("pf-x", "ERROR", name, "B", "b", "f", "u") if {
	name := "B"
}
`;

describe('branch sweep', () => {
  test('keepOnly leaves one violation block and renames the others out of the way', () => {
    expect(blockCount(rego)).toBe(2);
    const second = keepOnly(rego, 1);
    expect(blockCount(second)).toBe(1);
    expect(second).toContain('_pf_branchsweep_off_0 contains make_diag_full("pf-x", "ERROR", name, "A"');
    expect(second).toContain('violation contains make_diag_full("pf-x", "ERROR", name, "B"');
  });

  test('warnBlocks marks the blocks that emit WARN', () => {
    expect(warnBlocks(rego.replace('"B", "b"', '"B", "b"').replace('"pf-x", "ERROR", name, "B"', '"pf-x", "WARN", name, "B"'))).toEqual([false, true]);
  });

  test('a rule outside the baseline must have every block measured, and a baseline only shrinks', () => {
    const baseline = new Map([['pf-old', 2], ['pf-gone', 1]]);
    const { over, stale } = checkAgainst([
      { rule: 'pf-new', blocks: 3, unmeasured: [2] },
      { rule: 'pf-old', blocks: 4, unmeasured: [1] },
    ], baseline);
    expect(over).toHaveLength(1);
    expect(over[0]).toMatch(/^pf-new: 1 of 3 blocks/);
    expect(stale.sort()).toEqual([
      'pf-gone: no longer a multi-block rule; remove it from rules/_branch-baseline.txt',
      'pf-old: 1 unmeasured now, baseline says 2; lower it in rules/_branch-baseline.txt',
    ]);
  });
});
