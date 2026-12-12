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

import * as rbac from '../rbac';
import { logPrint } from '../log';
import { PolicyOp } from './model';
import * as util from '../util';

// ruleKey returns the key of a rule in the rule index, or undefined when the rule is not an array of strings.
export function ruleKey(rule: string[]): string | undefined {
  if (!Array.isArray(rule) || !rule.every((value) => typeof value === 'string')) {
    return undefined;
  }
  return JSON.stringify(rule);
}

// Assertion represents an expression in a section of the model.
// For example: r = sub, obj, act
export class Assertion {
  public key: string;
  public value: string;
  public tokens: string[];
  public paramsTokens: string[];
  public policy: string[][];
  public rm: rbac.RoleManager;
  public fieldIndexMap: Map<string, number>;
  // policyVersion changes whenever rules are added to, removed from, replaced in or reordered in policy.
  public policyVersion = 0;
  private ruleIndex?: { policy: string[][]; length: number; counts: Map<string, number> };
  private valueIndex?: { policy: string[][]; length: number; version: number; fields: Map<number, Map<string, number[]> | undefined> };

  /**
   * constructor is the constructor for Assertion.
   */
  constructor() {
    this.key = '';
    this.value = '';
    this.tokens = [];
    this.paramsTokens = [];
    this.policy = [];
    this.rm = new rbac.DefaultRoleManager(10);
    this.fieldIndexMap = new Map<string, number>();
  }

  // ruleCounts returns how many times each rule occurs in policy, rebuilt when policy was replaced or resized.
  public ruleCounts(): Map<string, number> {
    const index = this.ruleIndex;
    if (index && index.policy === this.policy && index.length === this.policy.length) {
      return index.counts;
    }
    const counts = new Map<string, number>();
    for (const rule of this.policy) {
      const key = JSON.stringify(rule);
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    this.commitRuleCounts(counts);
    return counts;
  }

  // commitRuleCounts records counts as the rule index of the current policy.
  public commitRuleCounts(counts: Map<string, number>): void {
    this.ruleIndex = { policy: this.policy, length: this.policy.length, counts };
    this.policyVersion++;
  }

  // policyValueIndex maps each value of the field to the positions of the rules that hold it, in policy order.
  // It returns undefined when a rule does not hold a string in the field.
  public policyValueIndex(field: number): Map<string, number[]> | undefined {
    let index = this.valueIndex;
    if (!index || index.policy !== this.policy || index.length !== this.policy.length || index.version !== this.policyVersion) {
      index = { policy: this.policy, length: this.policy.length, version: this.policyVersion, fields: new Map() };
      this.valueIndex = index;
    }
    if (index.fields.has(field)) {
      return index.fields.get(field);
    }

    let buckets: Map<string, number[]> | undefined = new Map<string, number[]>();
    for (let i = 0; i < this.policy.length; i++) {
      const value = this.policy[i]?.[field];
      if (typeof value !== 'string') {
        buckets = undefined;
        break;
      }
      const bucket = buckets.get(value);
      if (bucket) {
        bucket.push(i);
      } else {
        buckets.set(value, [i]);
      }
    }
    index.fields.set(field, buckets);
    return buckets;
  }

  public hasRule(rule: string[]): boolean {
    const key = ruleKey(rule);
    if (key === undefined) {
      return this.policy.some((n: string[]) => util.arrayEquals(n, rule));
    }
    return this.ruleCounts().has(key);
  }

  public async buildIncrementalRoleLinks(rm: rbac.RoleManager, op: PolicyOp, rules: string[][]): Promise<void> {
    this.rm = rm;
    const count = (this.value.match(/_/g) || []).length;
    if (count < 2) {
      throw new Error('the number of "_" in role definition should be at least 2');
    }
    for (let rule of rules) {
      if (rule.length < count) {
        throw new Error('grouping policy elements do not meet role definition');
      }
      if (rule.length > count) {
        rule = rule.slice(0, count);
      }
      switch (op) {
        case PolicyOp.PolicyAdd:
          await this.rm.addLink(rule[0], rule[1], ...rule.slice(2, count - this.paramsTokens.length));
          break;
        case PolicyOp.PolicyRemove:
          await this.rm.deleteLink(rule[0], rule[1], ...rule.slice(2, count - this.paramsTokens.length));
          break;
        default:
          throw new Error('unsupported operation');
      }
    }
  }

  public async buildRoleLinks(rm: rbac.RoleManager): Promise<void> {
    this.rm = rm;
    const count = (this.value.match(/_/g) || []).length;
    if (count < 2) {
      throw new Error('the number of "_" in role definition should be at least 2');
    }
    for (let rule of this.policy) {
      if (rule.length > count) {
        rule = rule.slice(0, count);
      }
      await this.rm.addLink(rule[0], rule[1], ...rule.slice(2, count - this.paramsTokens.length));
    }
    logPrint(`Role links for: ${this.key}`);
    await this.rm.printRoles();
  }
}
