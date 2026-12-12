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
import { Model } from '../model';
import { parse } from 'csv-parse/sync';

export interface IPolicyParser {
  parse(line: string): string[][] | null;
}

// parseCsvLine parses a policy line as CSV. quoted[i] tells whether field i of the first row was in double quotes.
function parseCsvLine(line: string): { rows: string[][]; quoted: boolean[] } | null {
  if (!line || line.trimStart().charAt(0) === '#') {
    return null;
  }

  const quoted: boolean[] = [];
  const rows = parse(line, {
    delimiter: ',',
    skip_empty_lines: true,
    trim: true,
    relax_quotes: true,
    cast: (value, context) => {
      if (context.records === 0) {
        quoted[context.index] = context.quoting;
      }
      return value;
    },
  });
  return { rows, quoted };
}

export class BasicCsvParser implements IPolicyParser {
  parse(line: string): string[][] | null {
    const parsed = parseCsvLine(line);
    return parsed ? parsed.rows : null;
  }
}

export class BracketAwareCsvParser implements IPolicyParser {
  private readonly baseParser: IPolicyParser;

  constructor(baseParser: IPolicyParser = new BasicCsvParser()) {
    this.baseParser = baseParser;
  }

  parse(line: string): string[][] | null {
    let rawTokens: string[][] | null;
    let quoted: boolean[] = [];
    // Only the built-in CSV parsing tells which fields were quoted.
    if (this.baseParser.parse === BasicCsvParser.prototype.parse) {
      const parsed = parseCsvLine(line);
      rawTokens = parsed ? parsed.rows : null;
      quoted = parsed ? parsed.quoted : [];
    } else {
      rawTokens = this.baseParser.parse(line);
    }
    if (!rawTokens || !rawTokens[0]) {
      return null;
    }

    const tokens = rawTokens[0];
    const processedTokens: string[] = [];
    let currentToken = '';
    let bracketCount = 0;

    tokens.forEach((token, i) => {
      // A quoted field is a whole field, so its brackets never join it with the next fields.
      if (!quoted[i]) {
        for (const char of token) {
          if (char === '(') bracketCount++;
          else if (char === ')') bracketCount--;
        }
      }

      currentToken += (currentToken ? ',' : '') + token;

      if (bracketCount === 0) {
        processedTokens.push(currentToken);
        currentToken = '';
      }
    });

    if (bracketCount !== 0) {
      throw new Error(`Unmatched brackets in policy line: ${line}`);
    }

    return processedTokens.length > 0 ? [processedTokens] : null;
  }
}

export class PolicyLoader {
  private readonly parser: IPolicyParser;

  constructor(parser: IPolicyParser = new BracketAwareCsvParser()) {
    this.parser = parser;
  }

  loadPolicyLine(line: string, model: Model): void {
    const tokens = this.parser.parse(line);
    if (!tokens || !tokens[0]) {
      return;
    }

    let key = tokens[0][0].trim();
    if (key.startsWith('"') && key.endsWith('"')) {
      key = key.slice(1, -1);
    }
    if (!key) {
      throw new Error(`invalid policy rule ${JSON.stringify(line)}: missing policy type`);
    }

    const sec = key.substring(0, 1);
    const item = model.model.get(sec);
    if (!item) {
      return;
    }

    const policy = item.get(key);
    if (!policy) {
      return;
    }

    // The CSV parser has already removed the quotes and turned "" into "
    const values = tokens[0].slice(1).map((v) => v.trim());

    const counts = policy.ruleCounts();
    const ruleKey = JSON.stringify(values);
    if (counts.has(ruleKey)) {
      return; // skip duplicated policy
    }
    policy.policy.push(values);
    counts.set(ruleKey, 1);
    policy.commitRuleCounts(counts);
  }
}

export class Helper {
  private static readonly policyLoader = new PolicyLoader();

  public static loadPolicyLine(line: string, model: Model): void {
    Helper.policyLoader.loadPolicyLine(line, model);
  }
}
