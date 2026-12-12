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
import * as util from '../util';
import { Config, ConfigInterface } from '../config';
import { Assertion, ruleKey } from './assertion';
import { getLogger, logPrint } from '../log';
import { DefaultRoleManager } from '../rbac';
import { EffectExpress, FieldIndex } from '../constants';
import { FileSystem } from '../persist/fileSystem';

const defaultDomain = '';
const defaultSeparator = '::';

export const sectionNameMap: { [index: string]: string } = {
  r: 'request_definition',
  p: 'policy_definition',
  g: 'role_definition',
  e: 'policy_effect',
  m: 'matchers',
};

export enum PolicyOp {
  PolicyAdd,
  PolicyRemove,
}

export const requiredSections = ['r', 'p', 'e', 'm'];

export class Model {
  // Model represents the whole access control model.
  // Mest-map is the collection of assertions, can be "r", "p", "g", "e", "m".
  public model: Map<string, Map<string, Assertion>>;

  /**
   * constructor is the constructor for Model.
   */
  constructor() {
    this.model = new Map<string, Map<string, Assertion>>();
  }

  private loadAssertion(cfg: ConfigInterface, sec: string, key: string): boolean {
    const secName = sectionNameMap[sec];
    const value = cfg.getString(`${secName}::${key}`);
    return this.addDef(sec, key, value);
  }

  private getKeySuffix(i: number): string {
    if (i === 1) {
      return '';
    }

    return i.toString();
  }

  private loadSection(cfg: ConfigInterface, sec: string): void {
    let i = 1;
    for (;;) {
      if (!this.loadAssertion(cfg, sec, sec + this.getKeySuffix(i))) {
        break;
      } else {
        i++;
      }
    }
  }

  // addDef adds an assertion to the model.
  public addDef(sec: string, key: string, value: string): boolean {
    if (value === '') {
      return false;
    }

    const ast = new Assertion();
    ast.key = key;
    ast.value = value;
    ast.fieldIndexMap = new Map<string, number>();

    if (sec === 'r' || sec === 'p') {
      const tokens = value.split(',').map((n) => n.trim());

      for (let i = 0; i < tokens.length; i++) {
        tokens[i] = key + '_' + tokens[i];
      }

      ast.tokens = tokens;
    } else if (sec === 'm') {
      value = util.escapeAssertion(value);

      const invalidOperators = /(?<![&|])&(?!&)|(?<![&|])\|(?!\|)|&{3,}|\|{3,}/g;
      if (invalidOperators.test(value)) {
        throw new Error(`Invalid operator in matcher`);
      }

      ast.value = value;
    } else {
      if (sec === 'g') {
        const params = value.match(/\((.*?)\)/);
        ast.paramsTokens = params ? params[1].split(',') : [];
      }
      ast.value = util.escapeAssertion(value);
    }

    const nodeMap = this.model.get(sec);

    if (nodeMap) {
      nodeMap.set(key, ast);
    } else {
      const assertionMap = new Map<string, Assertion>();
      assertionMap.set(key, ast);
      this.model.set(sec, assertionMap);
    }

    return true;
  }

  /**
   * loadModel loads the model from model CONF file.
   * @param path the model file path
   * @param fs {@link FileSystem}
   * @deprecated {@link loadModelFromFile}
   */
  public loadModel(path: string, fs?: FileSystem): void {
    this.loadModelFromFile(path, fs);
  }

  /**
   * loadModelFromFile loads the model from model CONF file.
   * @param path the model file path
   * @param fs {@link FileSystem}
   */
  public loadModelFromFile(path: string, fs?: FileSystem): void {
    const cfg = Config.newConfigFromFile(path, fs);

    this.loadModelFromConfig(cfg);
  }

  // loadModelFromText loads the model from the text.
  public loadModelFromText(text: string): void {
    const cfg = Config.newConfigFromText(text);

    this.loadModelFromConfig(cfg);
  }

  public loadModelFromConfig(cfg: ConfigInterface): void {
    for (const s in sectionNameMap) {
      this.loadSection(cfg, s);
    }

    const ms: string[] = [];
    requiredSections.forEach((n) => {
      if (!this.hasSection(n)) {
        ms.push(sectionNameMap[n]);
      }
    });

    if (ms.length > 0) {
      throw new Error(`missing required sections: ${ms.join(',')}`);
    }
  }

  private hasSection(sec: string): boolean {
    return this.model.get(sec) !== undefined;
  }

  // printModel prints the model to the log.
  public printModel(): void {
    logPrint('Model:');
    this.model.forEach((value, key) => {
      value.forEach((ast, astKey) => {
        logPrint(`${key}.${astKey}: ${ast.value}`);
      });
    });
  }

  // buildIncrementalRoleLinks provides incremental build the role inheritance relations.
  public async buildIncrementalRoleLinks(rm: rbac.RoleManager, op: PolicyOp, sec: string, ptype: string, rules: string[][]): Promise<void> {
    if (sec === 'g') {
      await this.model.get(sec)?.get(ptype)?.buildIncrementalRoleLinks(rm, op, rules);
    }
  }

  // buildRoleLinks initializes the roles in RBAC.
  public async buildRoleLinks(rmMap: Map<string, rbac.RoleManager>): Promise<void> {
    const astMap = this.model.get('g');
    if (!astMap) {
      return;
    }
    for (const key of astMap.keys()) {
      const ast = astMap.get(key);
      let rm = rmMap.get(key);
      if (!rm) {
        rm = new DefaultRoleManager(10);
        rmMap.set(key, rm);
      }
      await ast?.buildRoleLinks(rm);
    }
  }

  // clearPolicy clears all current policy.
  public clearPolicy(): void {
    this.model.forEach((value, key) => {
      if (key === 'p' || key === 'g') {
        value.forEach((ast) => {
          ast.policy = [];
          ast.policyVersion++;
        });
      }
    });
  }

  // snapshotPolicy saves the current rules and returns a function that puts them back.
  public snapshotPolicy(): () => void {
    const saved: [Assertion, string[][]][] = [];
    this.model.forEach((value, key) => {
      if (key === 'p' || key === 'g') {
        value.forEach((ast) => saved.push([ast, ast.policy.slice()]));
      }
    });
    return () => {
      for (const [ast, policy] of saved) {
        ast.policy = policy;
        ast.policyVersion++;
      }
    };
  }

  // getPolicy gets all rules in a policy.
  public getPolicy(sec: string, key: string): string[][] {
    const policy: string[][] = [];

    const ast = this.model.get(sec)?.get(key);
    if (ast) {
      policy.push(...ast.policy);
    }
    return policy;
  }

  // hasPolicy determines whether a model has the specified policy rule.
  public hasPolicy(sec: string, key: string, rule: string[]): boolean {
    const ast = this.model.get(sec)?.get(key);
    if (!ast) {
      return false;
    }
    return ast.hasRule(rule);
  }

  // addPolicy adds a policy rule to the model.
  public addPolicy(sec: string, key: string, rule: string[]): boolean {
    if (!this.hasPolicy(sec, key, rule)) {
      const ast = this.model.get(sec)?.get(key);
      if (!ast) {
        return false;
      }

      const counts = ast.ruleCounts();
      const policy = ast.policy;
      const tokens = ast.tokens;

      const priorityIndex = tokens.indexOf(`${key}_priority`);

      if (priorityIndex !== -1) {
        const priorityRule = rule[priorityIndex];
        const insertIndex = policy.findIndex((oneRule) => oneRule[priorityIndex] >= priorityRule);

        if (priorityIndex === -1) {
          policy.push(rule);
        } else {
          policy.splice(insertIndex, 0, rule);
        }
      } else {
        policy.push(rule);
      }
      const ruleIndexKey = JSON.stringify(rule);
      counts.set(ruleIndexKey, (counts.get(ruleIndexKey) ?? 0) + 1);
      ast.commitRuleCounts(counts);
      return true;
    }

    return false;
  }

  // addPolicies adds policy rules to the model.
  public addPolicies(sec: string, ptype: string, rules: string[][]): [boolean, string[][]] {
    const ast = this.model.get(sec)?.get(ptype);
    if (!ast) {
      return [false, []];
    }

    for (const rule of rules) {
      if (this.hasPolicy(sec, ptype, rule)) {
        return [false, []];
      }
    }

    const priorityFlag = ast.tokens.indexOf(`${ptype}_priority`) !== -1;

    if (priorityFlag) {
      rules.forEach((rule) => {
        this.addPolicy(sec, ptype, rule);
      });
    } else {
      const counts = ast.ruleCounts();
      ast.policy = ast.policy.concat(rules);
      for (const rule of rules) {
        const key = JSON.stringify(rule);
        counts.set(key, (counts.get(key) ?? 0) + 1);
      }
      ast.commitRuleCounts(counts);
    }

    return [true, rules];
  }

  // updatePolicy updates a policy from the model
  public updatePolicy(sec: string, ptype: string, oldRule: string[], newRule: string[]): boolean {
    const ast = this.model.get(sec)?.get(ptype);
    if (!ast) {
      return false;
    }

    if (!ast.hasRule(oldRule)) {
      return false;
    }
    const index = ast.policy.findIndex((r) => util.arrayEquals(r, oldRule));
    if (index === -1) {
      return false;
    }

    const priorityIndex = ast.tokens.indexOf(`${ptype}_priority`);

    if (priorityIndex !== -1 && oldRule[priorityIndex] !== newRule[priorityIndex]) {
      throw new Error('new rule should have the same priority with old rule.');
    }

    const counts = ast.ruleCounts();
    const oldKey = JSON.stringify(ast.policy[index]);
    const oldCount = counts.get(oldKey) ?? 0;
    if (oldCount <= 1) {
      counts.delete(oldKey);
    } else {
      counts.set(oldKey, oldCount - 1);
    }
    ast.policy[index] = newRule;
    const newKey = JSON.stringify(newRule);
    counts.set(newKey, (counts.get(newKey) ?? 0) + 1);
    ast.commitRuleCounts(counts);

    return true;
  }

  // removePolicy removes a policy rule from the model.
  public removePolicy(sec: string, key: string, rule: string[]): boolean {
    if (this.hasPolicy(sec, key, rule)) {
      const ast = this.model.get(sec)?.get(key);
      if (!ast) {
        return false;
      }
      const counts = ast.ruleCounts();
      const ruleIndexKey = ruleKey(rule);
      if (ruleIndexKey !== undefined && counts.get(ruleIndexKey) === 1) {
        ast.policy.splice(
          ast.policy.findIndex((r) => util.arrayEquals(rule, r)),
          1
        );
        counts.delete(ruleIndexKey);
      } else {
        ast.policy = ast.policy.filter((r) => {
          if (!util.arrayEquals(rule, r)) {
            return true;
          }
          counts.delete(JSON.stringify(r));
          return false;
        });
      }
      ast.commitRuleCounts(counts);
      return true;
    }

    return false;
  }

  // removePolicies removes policy rules from the model.
  public removePolicies(sec: string, ptype: string, rules: string[][]): [boolean, string[][]] {
    const effects: string[][] = [];
    const ast = this.model.get(sec)?.get(ptype);
    if (!ast) {
      return [false, []];
    }

    for (const rule of rules) {
      if (!this.hasPolicy(sec, ptype, rule)) {
        return [false, []];
      }
    }

    if (rules.some((rule) => ruleKey(rule) === undefined)) {
      for (const rule of rules) {
        ast.policy = ast.policy.filter((r: string[]) => {
          const equals = util.arrayEquals(rule, r);
          if (equals) {
            effects.push(r);
          }
          return !equals;
        });
      }
      ast.policyVersion++;
      return [true, effects];
    }

    const counts = ast.ruleCounts();
    const removed = new Map<string, string[][]>();
    for (const rule of rules) {
      removed.set(JSON.stringify(rule), []);
    }
    ast.policy = ast.policy.filter((r: string[]) => {
      const matches = removed.get(JSON.stringify(r));
      if (matches === undefined) {
        return true;
      }
      matches.push(r);
      return false;
    });
    for (const rule of rules) {
      const key = JSON.stringify(rule);
      const matches = removed.get(key);
      if (matches) {
        effects.push(...matches);
        removed.delete(key);
        counts.delete(key);
      }
    }
    ast.commitRuleCounts(counts);

    return [true, effects];
  }

  // getFilteredPolicy gets rules based on field filters from a policy.
  public getFilteredPolicy(sec: string, key: string, fieldIndex: number, ...fieldValues: string[]): string[][] {
    const res: string[][] = [];
    const ast = this.model.get(sec)?.get(key);
    if (!ast) {
      return res;
    }
    for (const rule of ast.policy) {
      let matched = true;
      for (let i = 0; i < fieldValues.length; i++) {
        const fieldValue = fieldValues[i];
        if (fieldValue !== '' && rule[fieldIndex + i] !== fieldValue) {
          matched = false;
          break;
        }
      }

      if (matched) {
        res.push(rule);
      }
    }

    return res;
  }

  // removeFilteredPolicy removes policy rules based on field filters from the model.
  public removeFilteredPolicy(sec: string, key: string, fieldIndex: number, ...fieldValues: string[]): [boolean, string[][]] {
    const res = [];
    const effects: string[][] = [];
    let bool = false;
    if (fieldValues.length === 0) {
      return [false, effects];
    }
    const ast = this.model.get(sec)?.get(key);
    if (!ast) {
      return [false, []];
    }
    for (const rule of ast.policy) {
      let matched = true;
      for (let i = 0; i < fieldValues.length; i++) {
        const fieldValue = fieldValues[i];
        if (fieldValue !== '' && rule[fieldIndex + i] !== fieldValue) {
          matched = false;
          break;
        }
      }

      if (matched) {
        bool = true;
        effects.push(rule);
      } else {
        res.push(rule);
      }
    }

    if (effects.length !== 0) {
      ast.policy = res;
      ast.policyVersion++;
    }

    return [bool, effects];
  }

  // getValuesForFieldInPolicy gets all values for a field for all rules in a policy, duplicated values are removed.
  public getValuesForFieldInPolicy(sec: string, key: string, fieldIndex: number): string[] {
    const values: string[] = [];
    const ast = this.model.get(sec)?.get(key);
    if (!ast) {
      return values;
    }
    return util.arrayRemoveDuplicates(ast.policy.map((n: string[]) => n[fieldIndex]));
  }

  // getValuesForFieldInPolicyAllTypes gets all values for a field for all rules in a policy of all ptypes, duplicated values are removed.
  public getValuesForFieldInPolicyAllTypes(sec: string, fieldIndex: number): string[] {
    const values: string[] = [];

    const ast = this.model.get(sec);
    if (!ast) {
      return values;
    }

    for (const ptype of ast.keys()) {
      values.push(...this.getValuesForFieldInPolicy(sec, ptype, fieldIndex));
    }

    return util.arrayRemoveDuplicates(values);
  }

  // printPolicy prints the policy to log.
  public printPolicy(): void {
    if (!getLogger().isEnable()) {
      return;
    }
    logPrint('Policy:');
    this.model.forEach((map, key) => {
      if (key === 'p' || key === 'g') {
        map.forEach((ast) => {
          logPrint(`key, : ${ast.value}, : , ${ast.policy}`);
        });
      }
    });
  }

  /**
   * return the field index in fieldMap, if no this field in fieldMap, add it.
   */
  public getFieldIndex(ptype: string, field: string): number {
    const assertion = this.model.get('p')?.get(ptype);
    if (!assertion) {
      return -1;
    }

    let index = assertion.fieldIndexMap.get(field);
    if (index) {
      return index;
    }

    const pattern = ptype + '_' + field;
    index = -1;
    for (let i = 0; i < assertion.tokens.length; i++) {
      if (assertion.tokens[i] === pattern) {
        index = i;
        break;
      }
    }
    if (index === -1) {
      return index;
    }
    assertion.fieldIndexMap.set(field, index);
    return index;
  }

  /**
   * effectForPolicyType returns the effect of the e section that pairs with ptype
   * by suffix (p2 -> e2), falling back to the default e section.
   */
  private effectForPolicyType(ptype: string): string | undefined {
    const effects = this.model.get('e');
    return (effects?.get('e' + ptype.substring(1)) ?? effects?.get('e'))?.value;
  }

  /**
   * sort policies by subject hieraichy
   */
  public sortPoliciesBySubjectHierarchy(): void {
    const ptypes = [...(this.model.get('p')?.keys() ?? [])].filter(
      (ptype) => this.effectForPolicyType(ptype) === EffectExpress.SUBJECT_PRIORITY
    );
    if (ptypes.length === 0) {
      return;
    }

    const groupPolicies = this.model.get('g')?.get('g')?.policy;
    if (!groupPolicies) {
      return;
    }

    ptypes.forEach((ptype) => {
      const assertion = this.model.get('p')?.get(ptype);
      if (!assertion) {
        return;
      }
      const domainIndex = this.getFieldIndex(ptype, FieldIndex.Domain);
      const subIndex = this.getFieldIndex(ptype, FieldIndex.Subject);
      const subjectHierarchyMap = this.getSubjectHierarchyMap(groupPolicies);

      assertion.policy.sort((policyA, policyB) => {
        const domainA = domainIndex === -1 ? defaultDomain : policyA[domainIndex];
        const domainB = domainIndex === -1 ? defaultDomain : policyB[domainIndex];
        // A subject that takes part in no "g" rule has no depth, so it sorts as a root would.
        // Without the fallback the subtraction below yields NaN and scrambles the whole array.
        const priorityA = subjectHierarchyMap.get(this.getNameWithDomain(domainA, policyA[subIndex])) ?? 0;
        const priorityB = subjectHierarchyMap.get(this.getNameWithDomain(domainB, policyB[subIndex])) ?? 0;
        return priorityB - priorityA;
      });
      assertion.policyVersion++;
    });
  }

  /**
   * Calculate the priority of each policy store in Map<string, number>
   */
  getSubjectHierarchyMap(groupPolicies: string[][]): Map<string, number> {
    const subjectHierarchyMap = new Map<string, number>();
    if (!groupPolicies) {
      return subjectHierarchyMap;
    }

    const parentMap = new Map<string, string[]>();
    const subjects = new Set<string>();
    groupPolicies.forEach((policy) => {
      const domain = policy.length !== 2 ? policy[2] : defaultDomain;
      const child = this.getNameWithDomain(domain, policy[0]);
      const parent = this.getNameWithDomain(domain, policy[1]);
      const parents = parentMap.get(child);
      if (parents) {
        parents.push(parent);
      } else {
        parentMap.set(child, [parent]);
      }
      subjects.add(child);
      subjects.add(parent);
    });

    const visiting = new Set<string>();
    subjects.forEach((subject) => this.findHierarchy(parentMap, subjectHierarchyMap, visiting, subject));
    return subjectHierarchyMap;
  }

  // findHierarchy returns the level of a subject: 0 for a subject without parents, otherwise 10 more than its
  // deepest parent. A parent that leads back to the subject through a cycle is ignored.
  findHierarchy(
    parentMap: Map<string, string[]>,
    subjectHierarchyMap: Map<string, number>,
    visiting: Set<string>,
    subject: string
  ): number {
    const level = subjectHierarchyMap.get(subject);
    if (level !== undefined) {
      return level;
    }
    let result = 0;
    const parents = parentMap.get(subject);
    if (parents && !visiting.has(subject)) {
      visiting.add(subject);
      for (const parent of parents) {
        if (!visiting.has(parent)) {
          result = Math.max(result, this.findHierarchy(parentMap, subjectHierarchyMap, visiting, parent) + 10);
        }
      }
      visiting.delete(subject);
    }
    subjectHierarchyMap.set(subject, result);
    return result;
  }

  /**
   * get full name with domain
   */
  getNameWithDomain(domain: string, name: string): string {
    return domain + defaultSeparator + name;
  }
}

/**
 * newModel creates a model.
 */
export function newModel(...text: string[]): Model {
  const m = new Model();

  if (text.length === 2) {
    if (text[0] !== '') {
      m.loadModelFromFile(text[0]);
    }
  } else if (text.length === 1) {
    m.loadModelFromText(text[0]);
  } else if (text.length !== 0) {
    throw new Error('Invalid parameters for model.');
  }

  return m;
}

/**
 * newModelFromFile creates a model from a .CONF file.
 */
export function newModelFromFile(path: string, fs?: FileSystem): Model {
  const m = new Model();
  if (path) {
    m.loadModelFromFile(path, fs);
  }
  return m;
}

/**
 * newModelFromString creates a model from a string which contains model text.
 */
export function newModelFromString(text: string): Model {
  const m = new Model();
  m.loadModelFromText(text);
  return m;
}
