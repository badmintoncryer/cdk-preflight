// emulator-sweep の Neptune Analytics マッパー（scripts/emulator/neptunegraph.ts）。エミュレータは要らない。
import * as fs from 'fs';
import * as path from 'path';
import {
  generatedName, mapEndpoint, mapGraph, nameMap, neptunegraph, replaceTokens, roundTrip, targetOf, toApiInput,
} from '../scripts/emulator/neptunegraph';

const GRAPH = 'AWS::NeptuneGraph::Graph';
const ENDPOINT = 'AWS::NeptuneGraph::PrivateGraphEndpoint';
const BASE = { ProvisionedMemory: 16, ReplicaCount: 0, DeletionProtection: false, GraphName: 'pf-a1' };

describe('emulator-sweep Neptune Analytics mapper', () => {
  test('CloudFormation names become the API names, values are typed and Tags become a map', () => {
    expect(mapGraph({ ...BASE, ProvisionedMemory: '32', PublicConnectivity: 'true', VectorSearchConfiguration: { VectorSearchDimension: 8 }, Tags: [{ Key: 'k', Value: 'v' }] }, 'G')).toEqual({
      logicalId: 'G',
      input: {
        provisionedMemory: 32,
        replicaCount: 0,
        deletionProtection: false,
        graphName: 'pf-a1',
        publicConnectivity: true,
        vectorSearchConfiguration: { dimension: 8 },
        tags: { k: 'v' },
      },
    });
    expect(mapGraph({ ProvisionedMemory: 16 }, 'G').input.graphName).toBe(generatedName('G'));
    expect(mapEndpoint({ GraphIdentifier: 'g-0123456789', VpcId: 'vpc-1', SubnetIds: ['subnet-1'], SecurityGroupIds: ['sg-1'] }, 'E').input).toEqual({
      graphIdentifier: 'g-0123456789', vpcId: 'vpc-1', subnetIds: ['subnet-1'], vpcSecurityGroupIds: ['sg-1'],
    });
  });

  test('unknown fields, read-only fields, ImportTask, unsupported intrinsics, duplicate tag keys, other types and conditions are mapper errors', () => {
    expect(() => mapGraph({ ...BASE, Bogus: 1 }, 'G')).toThrow(/unhandled fields/);
    expect(() => mapGraph({ ...BASE, GraphArn: 'x' }, 'G')).toThrow(/unhandled fields/);
    expect(() => mapGraph({ ...BASE, VectorSearchConfiguration: { Dim: 1 } }, 'G')).toThrow(/unhandled fields/);
    expect(() => mapGraph({ ...BASE, ImportTask: { Source: 's3://b', RoleArn: 'arn:aws:iam::1:role/r' } }, 'G')).toThrow(/ImportTask/);
    expect(() => mapGraph({ ...BASE, GraphName: { 'Fn::Sub': 'x' } }, 'G')).toThrow(/intrinsic/);
    expect(() => mapGraph({ ...BASE, Tags: [{ Key: 'k', Value: 'a' }, { Key: 'k', Value: 'b' }] }, 'G')).toThrow(/duplicate tag key/);
    expect(() => mapEndpoint({ GraphIdentifier: { Ref: 'Nope' }, VpcId: 'vpc-1' }, 'E')).toThrow(/Ref to Nope/);
    expect(() => toApiInput({ Resources: { S: { Type: 'AWS::NeptuneGraph::GraphSnapshot', Properties: {} } } })).toThrow(/not mapped/);
    expect(() => toApiInput({ Resources: { G: { Type: GRAPH, Condition: 'X', Properties: BASE } } })).toThrow(/Condition/);
  });

  test('Ref and Fn::GetAtt to the template graph, VPC, subnets and security groups become tokens that are replaced by created ids', () => {
    const input = toApiInput({
      Resources: {
        G: { Type: GRAPH, Properties: BASE },
        V: { Type: 'AWS::EC2::VPC', Properties: { CidrBlock: '10.0.0.0/16' } },
        S: { Type: 'AWS::EC2::Subnet', Properties: { VpcId: { Ref: 'V' }, CidrBlock: '10.0.0.0/24', AvailabilityZone: 'us-east-1a' } },
        SG: { Type: 'AWS::EC2::SecurityGroup', Properties: { GroupDescription: 'd', VpcId: { 'Fn::GetAtt': ['V', 'VpcId'] } } },
        E: { Type: ENDPOINT, Properties: { GraphIdentifier: { 'Fn::GetAtt': 'G.GraphId' }, VpcId: { Ref: 'V' }, SubnetIds: [{ Ref: 'S' }], SecurityGroupIds: [{ Ref: 'SG' }] } },
      },
    });
    expect(input.prereqs.map((p) => p.logicalId)).toEqual(['V', 'S', 'SG']);
    expect(replaceTokens(input.endpoints[0].input, { G: 'g-1', V: 'vpc-1', S: 'subnet-1', SG: 'sg-1' })).toEqual({
      graphIdentifier: 'g-1', vpcId: 'vpc-1', subnetIds: ['subnet-1'], vpcSecurityGroupIds: ['sg-1'],
    });
    expect(() => replaceTokens(input.endpoints[0].input, {})).toThrow(/unresolved/);
  });

  test('graph names keep their first character and shape, and a missing name is generated', () => {
    const input = toApiInput({
      Resources: {
        A: { Type: GRAPH, Properties: { ...BASE, GraphName: 'g-pf66-name' } },
        B: { Type: GRAPH, Properties: { ...BASE, GraphName: 'Pf66-Name' } },
        C: { Type: GRAPH, Properties: { ProvisionedMemory: 16 } },
      },
    });
    const m = nameMap(input);
    expect(m.get('g-pf66-name')).toMatch(/^g-[a-z]{2}\d\d-[a-z]{4}$/);
    expect(m.get('Pf66-Name')).toMatch(/^P[a-z]\d\d-[A-Z][a-z]{3}$/);
    expect(m.get(generatedName('C'))).toMatch(/^cdkpf-c-[0-9a-f]{6}$/);
  });

  test('round trip compares the name, ignores subnet order and security groups, and checks tags separately', () => {
    expect(roundTrip(
      { graphName: 'a', provisionedMemory: 32, replicaCount: 0, vectorSearchConfiguration: { dimension: 8 }, tags: { k: 'v' } },
      { name: 'a', provisionedMemory: 16, replicaCount: 0, vectorSearchConfiguration: { dimension: 8 } },
      { k: 'w' },
    )).toEqual(['provisionedMemory: submitted 32 != returned 16', 'tags.k: submitted "v" != returned "w"']);
    expect(roundTrip({ graphIdentifier: 'g-1', vpcId: 'v', subnetIds: ['b', 'a'], vpcSecurityGroupIds: ['sg'] }, { vpcId: 'v', subnetIds: ['a', 'b'] }, undefined)).toEqual([]);
  });

  test('every Neptune Analytics fixture maps', () => {
    const dir = path.join(__dirname, '..', 'rules', 'neptunegraph');
    const errors: string[] = [];
    for (const r of fs.readdirSync(dir)) {
      for (const f of fs.readdirSync(path.join(dir, r, 'templates'))) {
        try {
          toApiInput(JSON.parse(fs.readFileSync(path.join(dir, r, 'templates', f), 'utf8')));
        } catch (e) {
          errors.push(`${r}/${f}: ${(e as Error).message}`);
        }
      }
    }
    expect(errors).toEqual([]);
  });

  test('mutants target the resource the fail template changes and keep the rest of the template', () => {
    const pass = { Resources: { A: { Type: GRAPH, Properties: BASE }, B: { Type: GRAPH, Properties: { ...BASE, GraphName: 'pf-b' } } } };
    const fail = { Resources: { A: pass.Resources.A, B: { Type: GRAPH, Properties: { ...pass.Resources.B.Properties, ReplicaCount: 3 } } } };
    expect(targetOf(pass, fail)).toBe('B');
    expect(targetOf(pass)).toBe('A');
    const ms = [...neptunegraph.mutants('pf-neptunegraph-x', pass, fail)];
    expect(ms[0]).toEqual(['base-pass', pass]);
    expect(ms.some(([k, t]) => k === 'fail-diff' && t.Resources.B.Properties.ReplicaCount === 3)).toBe(true);
    for (const [, t] of ms) expect(t.Resources.A).toEqual(pass.Resources.A);
  });
});
