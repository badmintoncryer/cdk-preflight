import { corpusProblems, unseenRules } from '../scripts/corpus-sweep';

test('a rule counts as seen when any of its types, or the wildcard, is in the corpus', () => {
  const rules = [
    { id: 'pf-a', resourceTypes: ['AWS::SNS::Topic'] },
    { id: 'pf-b', resourceTypes: ['AWS::VpcLattice::Service', 'AWS::SNS::Topic'] },
    { id: 'pf-c', resourceTypes: ['AWS::VpcLattice::Service'] },
    { id: 'pf-d', resourceTypes: ['*'] },
  ];
  expect(unseenRules(rules, new Set(['AWS::SNS::Topic']))).toEqual(['pf-c']);
  expect(unseenRules(rules, new Set())).toEqual(['pf-a', 'pf-b', 'pf-c']);
});

test('findings from several corpora are keyed by their own relative paths', () => {
  const f = (template: string) => ({ rule: 'pf-x', severity: 'ERROR', template, logicalId: 'R', message: 'm' });
  const accepted = new Set(['pf-x @aws-cdk/aws-msk-alpha/t.template.json R']);
  expect(corpusProblems([f('@aws-cdk/aws-msk-alpha/t.template.json')], accepted)).toEqual([]);
  expect(corpusProblems([f('@aws-solutions-constructs/p/t.template.json')], accepted))
    .toEqual([expect.stringMatching(/fires on a template an integ test deployed/), expect.stringMatching(/no longer fires/)]);
});
