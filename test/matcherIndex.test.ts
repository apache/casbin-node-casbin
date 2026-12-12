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

import { DefaultRoleManager, EnforceContext, Enforcer, newEnforcer, newModelFromString, Util } from '../src';
import { splitTopLevelConjuncts } from '../src/matcherIndex';

const request = `
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _
g2 = _, _
`;

const domainModel = `
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act, eft

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act`;

interface Case {
  name: string;
  model: string;
  indexed: boolean;
  domains?: boolean;
  pattern?: boolean;
  domainPattern?: boolean;
  priority?: boolean;
  subjectPriority?: boolean;
  json?: boolean;
}

// A full scan walks every path of the role graph for every rule, so the graphs are kept sparse.
function sizes(c: Case): { rules: number; links: number; requests: number } {
  if (c.pattern) {
    return { rules: 100, links: 30, requests: 20 };
  }
  return { rules: 300, links: 60, requests: c.json ? 15 : 60 };
}

const cases: Case[] = [
  {
    name: 'rbac',
    indexed: true,
    model: `${request}
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`,
  },
  {
    name: 'deny',
    indexed: true,
    model: `${request}
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`,
  },
  {
    name: 'deny-override',
    indexed: true,
    model: `${request}
[policy_effect]
e = !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`,
  },
  {
    name: 'priority',
    indexed: true,
    model: `${request}
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`,
  },
  {
    name: 'priority-column',
    indexed: true,
    priority: true,
    model: `
[request_definition]
r = sub, obj, act

[policy_definition]
p = priority, sub, obj, act, eft

[role_definition]
g = _, _

[policy_effect]
e = priority(p.eft) || deny

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`,
  },
  {
    name: 'subject-priority',
    indexed: true,
    subjectPriority: true,
    model: `${request}
[policy_effect]
e = subjectPriority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`,
  },
  {
    name: 'resource-roles',
    indexed: true,
    model: `${request}
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act`,
  },
  {
    name: 'keymatch',
    indexed: true,
    model: `${request}
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = (g(r.sub, p.sub) && keyMatch(r.obj, p.obj)) && regexMatch(r.act, p.act)`,
  },
  {
    name: 'equality',
    indexed: true,
    model: `${request}
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = p.sub == r.sub && r.obj === p.obj && r.act == p.act`,
  },
  {
    name: 'json-request',
    indexed: true,
    json: true,
    model: `${request}
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act`,
  },
  {
    name: 'disjunction',
    indexed: false,
    model: `${request}
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj || r.sub == "u1"`,
  },
  {
    name: 'opaque-first',
    indexed: false,
    model: `${request}
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = keyMatch(r.obj, p.obj) && g(r.sub, p.sub) && r.act == p.act`,
  },
  {
    name: 'pattern',
    indexed: true,
    pattern: true,
    model: `${request}
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act`,
  },
  { name: 'domains', indexed: true, domains: true, model: domainModel },
  { name: 'domain-pattern', indexed: true, domains: true, domainPattern: true, model: domainModel },
];

// mulberry32 is a small deterministic PRNG.
function random(seed: number): (n: number) => number {
  let a = seed + 0x9e3779b9;
  return (n: number): number => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * n);
  };
}

function setIndex(e: Enforcer, enabled: boolean): void {
  (e as any).disableMatcherIndex = !enabled;
}

async function decide(e: Enforcer, enabled: boolean, rvals: any[]): Promise<any[]> {
  setIndex(e, enabled);
  const outcome = (f: () => any): any => {
    try {
      return f();
    } catch (err) {
      return `error: ${err}`;
    }
  };
  const asyncResult = await e.enforceEx(...rvals).catch((err) => `error: ${err}`);
  const syncResult = outcome(() => e.enforceExSync(...rvals));
  setIndex(e, true);
  return [asyncResult, syncResult];
}

async function testSeed(c: Case, seed: number): Promise<void> {
  const e = await newEnforcer(newModelFromString(c.model));
  e.setRoleManager(new DefaultRoleManager([10, 3, 1][seed % 3]));
  if (c.pattern) {
    await e.addNamedMatchingFunc('g', Util.keyMatchFunc);
  }
  if (c.domainPattern) {
    await e.addNamedDomainMatchingFunc('g', Util.keyMatchFunc);
  }
  if (c.json) {
    e.enableAcceptJsonRequest(true);
  }

  const rnd = random(seed);
  const pick = (prefix: string, n: number): string => `${prefix}${rnd(n)}`;
  const subject = (): string => {
    if (c.pattern && rnd(5) === 0) {
      return 'r*';
    }
    return rnd(2) === 0 ? pick('u', 30) : pick('r', 20);
  };
  const domain = (): string => (c.domainPattern && rnd(4) === 0 ? 'd*' : pick('d', 3));
  const effects = ['allow', 'allow', 'allow', 'deny', 'unknown'];
  const acts = ['read', 'write', 'read|write'];

  const size = sizes(c);
  const seen = new Set<string>();
  const rules: string[][] = [];
  for (let i = 0; i < size.rules; i++) {
    let rule: string[];
    if (c.domains) {
      rule = [subject(), pick('d', 3), pick('o', 10), acts[rnd(2)], effects[rnd(effects.length)]];
    } else {
      const obj = rnd(4) === 0 ? `/${pick('o', 10)}/*` : pick('o', 10);
      rule = [subject(), obj, acts[rnd(acts.length)], effects[rnd(effects.length)]];
      if (c.priority) {
        rule.unshift(`${rnd(10)}`);
      }
    }
    if (!seen.has(JSON.stringify(rule))) {
      seen.add(JSON.stringify(rule));
      rules.push(rule);
    }
  }
  await e.addPolicies(rules);

  const linkSet = new Set<string>();
  const links: string[][] = [];
  for (let i = 0; i < size.links; i++) {
    const link = [subject(), pick('r', 20)];
    if (c.domains) {
      link.push(domain());
    }
    if (!linkSet.has(JSON.stringify(link))) {
      linkSet.add(JSON.stringify(link));
      links.push(link);
    }
  }
  await e.addGroupingPolicies(links);
  if (!c.domains) {
    const objLinks = new Set<string>();
    for (let i = 0; i < 20; i++) {
      objLinks.add(JSON.stringify([pick('o', 10), pick('o', 10)]));
    }
    await e.addNamedGroupingPolicies(
      'g2',
      [...objLinks].map((n) => JSON.parse(n))
    );
  }
  if (c.subjectPriority) {
    e.getModel().sortPoliciesBySubjectHierarchy();
  }

  const m = e.getModel().model.get('m')?.get('m')?.value ?? '';
  const effect = e.getModel().model.get('e')?.get('e')?.value ?? '';
  expect((e as any).getMatcherIndexPlan(m, 'r', 'p') !== undefined).toBe(c.indexed);
  let used = 0;
  const compare = async (rvals: any[]): Promise<void> => {
    const want = await decide(e, false, rvals);
    const got = await decide(e, true, rvals);
    if (JSON.stringify(got) !== JSON.stringify(want)) {
      throw new Error(`seed ${seed}, request ${JSON.stringify(rvals)}: full scan ${JSON.stringify(want)}, indexed ${JSON.stringify(got)}`);
    }
  };
  // ruleRequest is a request that the rule is written for.
  const ruleRequest = (rule: string[]): string[] => (c.priority ? rule.slice(1, 4) : rule.slice(0, c.domains ? 4 : 3));

  for (let i = 0; i < size.requests; i++) {
    let rvals: any[];
    const obj = rnd(3) === 0 ? `/${pick('o', 10)}/x` : pick('o', 10);
    if (c.domains) {
      rvals = [subject(), pick('d', 3), pick('o', 10), acts[rnd(2)]];
    } else {
      rvals = [subject(), obj, acts[rnd(2)]];
    }
    if (rnd(10) === 0) {
      rvals[0] = 'nobody';
    }
    if (rnd(20) === 0) {
      rvals[0] = { name: rvals[0] };
    }
    if (c.json && rnd(3) === 0) {
      rvals[0] = JSON.stringify(rvals[0]);
    }

    if ((e as any).matcherIndexCandidates(m, effect, new EnforceContext('r', 'p', 'e', 'm'), rvals)) {
      used++;
    }
    await compare(rvals);

    if (rnd(20) === 0) {
      await e.removeGroupingPolicy(...links[rnd(links.length)]);
    }
    if (rnd(20) === 0) {
      // Removing and adding back keeps the length of the policy but moves the rule.
      const rule = rules[rnd(rules.length)];
      if (await e.removePolicy(...rule)) {
        await compare(ruleRequest(rule));
        if (rnd(2) === 0) {
          await e.addPolicy(...rule);
          await compare(ruleRequest(rule));
        }
      }
    }
    if (rnd(10) === 0) {
      const old = rules[rnd(rules.length)];
      const updated = [...old];
      updated[c.priority ? 1 : 0] = subject();
      if ((await e.hasPolicy(...old)) && !(await e.hasPolicy(...updated))) {
        await e.updatePolicy(old, updated);
        await compare(ruleRequest(old));
        await compare(ruleRequest(updated));
      }
    }
    if (c.subjectPriority && rnd(30) === 0) {
      e.getModel().sortPoliciesBySubjectHierarchy();
    }
  }
  expect(used > 0).toBe(c.indexed && !c.pattern);
}

describe('matcher index gives the same decisions as a full scan', () => {
  for (const c of cases) {
    test(c.name, async () => {
      for (let seed = 0; seed < 3; seed++) {
        await testSeed(c, seed);
      }
    });
  }
});

test('a policy smaller than the index threshold is scanned', async () => {
  const e = await newEnforcer(newModelFromString(cases[0].model));
  await e.addPolicy('alice', 'data1', 'read', 'allow');
  await e.addGroupingPolicy('bob', 'alice');
  await expect(e.enforceEx('bob', 'data1', 'read')).resolves.toEqual([true, ['alice', 'data1', 'read', 'allow']]);
  await expect(e.enforce('bob', 'data2', 'read')).resolves.toBe(false);
});

test('a request with no candidate rules is decided like a non-matching rule', async () => {
  const e = await newEnforcer(newModelFromString(cases[2].model));
  const rules: string[][] = [];
  for (let i = 0; i < 20; i++) {
    rules.push([`u${i}`, 'data1', 'read', 'deny']);
  }
  await e.addPolicies(rules);
  await expect(e.enforceEx('nobody', 'data1', 'read')).resolves.toEqual([true, []]);
  await expect(e.enforceEx('u3', 'data1', 'read')).resolves.toEqual([false, ['u3', 'data1', 'read', 'deny']]);
});

test('getLinkedRoles follows the role hierarchy without creating roles', async () => {
  const e = await newEnforcer(newModelFromString(domainModel));
  await e.addGroupingPolicy('alice', 'admin', 'd1');
  await e.addGroupingPolicy('admin', 'root', 'd1');
  const rm = e.getRoleManager() as any;
  expect(rm.getLinkedRoles('alice', 'd1')).toEqual(['alice', 'admin', 'root']);
  expect(rm.getLinkedRoles('alice', 'd2')).toEqual(['alice']);
  await expect(rm.getAllDomains()).resolves.toEqual(['d1']);
});

test('splitTopLevelConjuncts', () => {
  const split: [string, string[] | undefined][] = [
    ['g(r_sub, p_sub) && r_obj == p_obj', ['g(r_sub, p_sub)', 'r_obj == p_obj']],
    ['(a && b) && keyMatch(r_obj, "x&&y")', ['(a && b)', 'keyMatch(r_obj, "x&&y")']],
    ['a && b || c', undefined],
    ['a ? b : c', undefined],
    ['a && "x||y"', ['a', '"x||y"']],
    ['a != b && c <= d', ['a != b', 'c <= d']],
  ];
  for (const [exp, want] of split) {
    expect(splitTopLevelConjuncts(exp)).toEqual(want);
  }
});
