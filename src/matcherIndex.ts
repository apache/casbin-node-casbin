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

// minIndexedPolicySize is the smallest policy that is filtered through the
// matcher index; scanning fewer rules costs less than finding the candidates.
export const minIndexedPolicySize = 16;

// MatcherIndexTerm is a top-level conjunct of the matcher that can only be true
// for rules whose policy field holds one of a known set of names:
// g(r_x, p_y[, domain]) holds only for p_y in the roles linked to r_x, and
// r_x == p_y only for p_y equal to r_x.
export interface MatcherIndexTerm {
  gName: string;
  requestToken: string;
  requestIndex: number;
  policyToken: string;
  policyIndex: number;
  domainToken: string;
  domainIndex: number;
  domainLiteral: string;
  hasDomain: boolean;
}

const callRegex =
  /^([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*(?:,\s*("[^"\\]*"|'[^'\\]*'|[A-Za-z0-9_]+)\s*)?\)$/;
const equalRegex = /^([A-Za-z0-9_]+)\s*===?\s*([A-Za-z0-9_]+)$/;

// analyzeMatcherIndex returns the terms the matcher index can use, in the order
// the matcher evaluates them. Only the conjuncts before the first one that is
// not a term are returned, so that skipping a rule never skips an evaluation
// that could throw or return something other than false.
export function analyzeMatcherIndex(
  expString: string,
  rTokens: string[],
  pTokens: string[],
  isRoleDefinition: (name: string) => boolean
): MatcherIndexTerm[] | undefined {
  const conjuncts = flattenConjuncts(expString);
  if (!conjuncts) {
    return undefined;
  }

  const terms: MatcherIndexTerm[] = [];
  for (const conjunct of conjuncts) {
    const term = parseTerm(conjunct, rTokens, pTokens, isRoleDefinition);
    if (!term) {
      break;
    }
    terms.push(term);
  }
  return terms.length === 0 ? undefined : terms;
}

function parseTerm(
  conjunct: string,
  rTokens: string[],
  pTokens: string[],
  isRoleDefinition: (name: string) => boolean
): MatcherIndexTerm | undefined {
  const call = callRegex.exec(conjunct);
  if (call) {
    const term = newTerm(call[1], call[2], call[3], rTokens, pTokens);
    if (!term || !isRoleDefinition(term.gName)) {
      return undefined;
    }
    const domain = call[4];
    if (domain === undefined) {
      return term;
    }
    term.hasDomain = true;
    if (domain[0] === '"' || domain[0] === "'") {
      term.domainLiteral = domain.slice(1, -1);
      return term;
    }
    term.domainToken = domain;
    term.domainIndex = rTokens.indexOf(domain);
    return term.domainIndex === -1 ? undefined : term;
  }

  const equal = equalRegex.exec(conjunct);
  if (equal) {
    return newTerm('', equal[1], equal[2], rTokens, pTokens) ?? newTerm('', equal[2], equal[1], rTokens, pTokens);
  }
  return undefined;
}

function newTerm(
  gName: string,
  requestToken: string,
  policyToken: string,
  rTokens: string[],
  pTokens: string[]
): MatcherIndexTerm | undefined {
  const requestIndex = rTokens.indexOf(requestToken);
  const policyIndex = pTokens.indexOf(policyToken);
  if (requestIndex === -1 || policyIndex === -1) {
    return undefined;
  }
  return {
    gName,
    requestToken,
    requestIndex,
    policyToken,
    policyIndex,
    domainToken: '',
    domainIndex: -1,
    domainLiteral: '',
    hasDomain: false,
  };
}

// flattenConjuncts returns the operands of the top-level && operators in
// evaluation order, also splitting operands that are themselves conjunctions in
// parentheses. It returns undefined when an operator with a lower precedence
// than && appears at the top level.
function flattenConjuncts(expString: string): string[] | undefined {
  const conjuncts = splitTopLevelConjuncts(expString);
  if (!conjuncts) {
    return undefined;
  }
  const res: string[] = [];
  for (const conjunct of conjuncts) {
    const inner = trimOuterParentheses(conjunct);
    const split = inner === conjunct ? undefined : flattenConjuncts(inner);
    if (split) {
      res.push(...split);
    } else {
      res.push(inner);
    }
  }
  return res;
}

// splitTopLevelConjuncts splits expString at the && operators outside brackets
// and string literals.
export function splitTopLevelConjuncts(expString: string): string[] | undefined {
  const conjuncts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < expString.length; i++) {
    const c = expString[i];
    switch (c) {
      case '"':
      case "'":
      case '`': {
        const end = literalEnd(expString, i);
        if (end === -1) {
          return undefined;
        }
        i = end;
        break;
      }
      case '(':
      case '[':
      case '{':
        depth++;
        break;
      case ')':
      case ']':
      case '}':
        depth--;
        if (depth < 0) {
          return undefined;
        }
        break;
      case '&':
        if (depth === 0 && expString[i + 1] === '&') {
          conjuncts.push(expString.slice(start, i).trim());
          i++;
          start = i + 1;
        }
        break;
      case '|':
        if (depth === 0 && expString[i + 1] === '|') {
          return undefined;
        }
        break;
      case '?':
      case ':':
      case ',':
      case '=':
        if (depth === 0 && (c !== '=' || isAssignment(expString, i))) {
          return undefined;
        }
        break;
    }
  }
  if (depth !== 0) {
    return undefined;
  }
  conjuncts.push(expString.slice(start).trim());
  return conjuncts;
}

// isAssignment reports whether the = at i is a lone = rather than part of a
// comparison operator.
function isAssignment(s: string, i: number): boolean {
  return !'=!<>'.includes(s[i - 1] ?? '') && s[i + 1] !== '=';
}

// literalEnd returns the index of the quote that closes the string literal
// opening at s[i], or -1 when it is not closed.
function literalEnd(s: string, i: number): number {
  const quote = s[i];
  let j = i + 1;
  while (j < s.length && s[j] !== quote) {
    if (s[j] === '\\' && quote !== '`') {
      j++;
    }
    j++;
  }
  return j < s.length ? j : -1;
}

// trimOuterParentheses removes parentheses that enclose the whole expression.
export function trimOuterParentheses(s: string): string {
  while (s.length >= 2 && s[0] === '(' && s[s.length - 1] === ')') {
    let depth = 0;
    for (let i = 0; i < s.length - 1; i++) {
      const c = s[i];
      if (c === '"' || c === "'" || c === '`') {
        i = literalEnd(s, i);
        if (i === -1) {
          return s;
        }
      } else if (c === '(') {
        depth++;
      } else if (c === ')') {
        depth--;
      }
      if (depth === 0) {
        return s;
      }
    }
    s = s.slice(1, -1).trim();
  }
  return s;
}
