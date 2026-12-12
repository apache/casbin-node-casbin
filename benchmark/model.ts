// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

import { Enforcer, newEnforcer, Util } from '../src';

interface Benchmark {
  name: string;
  setup: () => Promise<() => Promise<boolean>>;
}

const benchTime = 1e9;
const samples = 5;

function rawEnforce(sub: string, obj: string, act: string): boolean {
  const policy = [
    ['alice', 'data1', 'read'],
    ['bob', 'data2', 'write'],
  ];
  for (const rule of policy) {
    if (sub === rule[0] && obj === rule[1] && act === rule[2]) {
      return true;
    }
  }
  return false;
}

function enforceOf(e: Enforcer, ...request: any[]): () => Promise<boolean> {
  return (): Promise<boolean> => e.enforce(...request);
}

async function rbacEnforcer(roles: number, users: number): Promise<Enforcer> {
  const e = await newEnforcer('examples/rbac_model.conf');
  const pPolicies: string[][] = [];
  for (let i = 0; i < roles; i++) {
    pPolicies.push([`group${i}`, `data${Math.floor(i / 10)}`, 'read']);
  }
  await e.addPolicies(pPolicies);
  const gPolicies: string[][] = [];
  for (let i = 0; i < users; i++) {
    gPolicies.push([`user${i}`, `group${Math.floor(i / 10)}`]);
  }
  await e.addGroupingPolicies(gPolicies);
  return e;
}

function rbacModelSizes(name: string, roles: number, resources: number, users: number): Benchmark {
  return {
    name: `RBACModelSizes/${name}`,
    setup: async (): Promise<() => Promise<boolean>> => {
      const e = await newEnforcer('examples/rbac_model.conf');
      const pPolicies: string[][] = [];
      for (let i = 0; i < roles; i++) {
        pPolicies.push([`group-has-a-very-long-name-${i}`, `data-has-a-very-long-name-${i % resources}`, 'read']);
      }
      await e.addPolicies(pPolicies);
      const gPolicies: string[][] = [];
      for (let i = 0; i < users; i++) {
        gPolicies.push([`user-has-a-very-long-name-${i}`, `group-has-a-very-long-name-${i % roles}`]);
      }
      await e.addGroupingPolicies(gPolicies);

      const enforcements: string[][] = [];
      for (let i = 0; i < 17; i++) {
        const userNum = Math.floor(users / 17) * i;
        const roleNum = userNum % roles;
        let resourceNum = roleNum % resources;
        if (i % 2 === 0) {
          resourceNum = (resourceNum + 1) % resources;
        }
        enforcements.push([`user-has-a-very-long-name-${userNum}`, `data-has-a-very-long-name-${resourceNum}`, 'read']);
      }
      let next = 0;
      return (): Promise<boolean> => {
        const request = enforcements[next];
        next = (next + 1) % enforcements.length;
        return e.enforce(...request);
      };
    },
  };
}

const benchmarks: Benchmark[] = [
  {
    name: 'Raw',
    setup: async (): Promise<() => Promise<boolean>> => async (): Promise<boolean> => rawEnforce('alice', 'data1', 'read'),
  },
  {
    name: 'BasicModel',
    setup: async (): Promise<() => Promise<boolean>> =>
      enforceOf(await newEnforcer('examples/basic_model.conf', 'examples/basic_policy.csv'), 'alice', 'data1', 'read'),
  },
  {
    name: 'RBACModel',
    setup: async (): Promise<() => Promise<boolean>> =>
      enforceOf(await newEnforcer('examples/rbac_model.conf', 'examples/rbac_policy.csv'), 'alice', 'data2', 'read'),
  },
  rbacModelSizes('small', 100, 10, 1000),
  rbacModelSizes('medium', 1000, 100, 10000),
  rbacModelSizes('large', 10000, 1000, 100000),
  {
    name: 'RBACModelSmall',
    setup: async (): Promise<() => Promise<boolean>> => enforceOf(await rbacEnforcer(100, 1000), 'user501', 'data9', 'read'),
  },
  {
    name: 'RBACModelMedium',
    setup: async (): Promise<() => Promise<boolean>> => enforceOf(await rbacEnforcer(1000, 10000), 'user5001', 'data99', 'read'),
  },
  {
    name: 'RBACModelLarge',
    setup: async (): Promise<() => Promise<boolean>> => enforceOf(await rbacEnforcer(10000, 100000), 'user50001', 'data999', 'read'),
  },
  {
    name: 'RBACModelWithResourceRoles',
    setup: async (): Promise<() => Promise<boolean>> =>
      enforceOf(
        await newEnforcer('examples/rbac_with_resource_roles_model.conf', 'examples/rbac_with_resource_roles_policy.csv'),
        'alice',
        'data1',
        'read'
      ),
  },
  {
    name: 'RBACModelWithDomains',
    setup: async (): Promise<() => Promise<boolean>> =>
      enforceOf(
        await newEnforcer('examples/rbac_with_domains_model.conf', 'examples/rbac_with_domains_policy.csv'),
        'alice',
        'domain1',
        'data1',
        'read'
      ),
  },
  {
    name: 'ABACModel',
    setup: async (): Promise<() => Promise<boolean>> =>
      enforceOf(await newEnforcer('examples/abac_model.conf'), 'alice', { Name: 'data1', Owner: 'alice' }, 'read'),
  },
  {
    name: 'ABACRuleModel',
    setup: async (): Promise<() => Promise<boolean>> => {
      const e = await newEnforcer('examples/abac_rule_model.conf');
      for (let i = 0; i < 1000; i++) {
        await e.addPolicy('r.sub.Age > 20', `data${i}`, 'read');
      }
      return enforceOf(e, { Name: 'alice', Age: 18 }, 'data100', 'read');
    },
  },
  {
    name: 'KeyMatchModel',
    setup: async (): Promise<() => Promise<boolean>> =>
      enforceOf(await newEnforcer('examples/keymatch_model.conf', 'examples/keymatch_policy.csv'), 'alice', '/alice_data/resource1', 'GET'),
  },
  {
    name: 'RBACModelWithDeny',
    setup: async (): Promise<() => Promise<boolean>> =>
      enforceOf(await newEnforcer('examples/rbac_with_deny_model.conf', 'examples/rbac_with_deny_policy.csv'), 'alice', 'data1', 'read'),
  },
  {
    name: 'PriorityModel',
    setup: async (): Promise<() => Promise<boolean>> =>
      enforceOf(await newEnforcer('examples/priority_model.conf', 'examples/priority_policy.csv'), 'alice', 'data1', 'read'),
  },
  {
    name: 'RBACModelWithDomainPatternLarge',
    setup: async (): Promise<() => Promise<boolean>> => {
      const e = await newEnforcer(
        'benchmark/rbac_with_pattern_large_scale_model.conf',
        'benchmark/rbac_with_pattern_large_scale_policy.csv'
      );
      await e.addNamedDomainMatchingFunc('g', Util.keyMatch4Func);
      await e.buildRoleLinks();
      return enforceOf(e, 'staffUser1001', '/orgs/1/sites/site001', 'App001.Module001.Action1001');
    },
  },
];

async function runN(op: () => Promise<boolean>, n: number): Promise<number> {
  const start = process.hrtime.bigint();
  for (let i = 0; i < n; i++) {
    await op();
  }
  return Number(process.hrtime.bigint() - start);
}

async function measure(op: () => Promise<boolean>): Promise<[number, number]> {
  let n = 1;
  let elapsed = await runN(op, n);
  while (elapsed < benchTime) {
    const perOp = Math.max(elapsed / n, 1);
    n = Math.min(Math.ceil((benchTime * 1.2) / perOp), n * 100);
    elapsed = await runN(op, n);
  }
  return [n, elapsed / n];
}

async function main(): Promise<void> {
  const filter = new RegExp(process.argv[2] || '.');
  for (const benchmark of benchmarks) {
    if (!filter.test(benchmark.name)) {
      continue;
    }
    const op = await benchmark.setup();
    await measure(op);
    const results: number[] = [];
    let iterations = 0;
    for (let i = 0; i < samples; i++) {
      const [n, nsPerOp] = await measure(op);
      iterations = n;
      results.push(nsPerOp);
    }
    results.sort((a, b) => a - b);
    const median = results[Math.floor(samples / 2)];
    console.log(`Benchmark${benchmark.name}`.padEnd(48) + String(iterations).padStart(12) + `${median.toFixed(1)} ns/op`.padStart(16));
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
