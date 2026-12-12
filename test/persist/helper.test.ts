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

import { BasicCsvParser, BracketAwareCsvParser, Helper, IPolicyParser, newModel } from '../../src';

test('test Helper.loadPolicyLine', async () => {
  const m = newModel();
  m.loadModelFromText(`
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
  `);

  const testdata = [
    'p, admin, /, GET',
    '# test comment 1',
    '  # test comment 2',
    `p,    "admin",  /,  POST`,
    `"p", "admin", "/",  "PUT"`,
    `"p","admin",/, "DELETE"`,
    `p,   " admin","/ ", "PATCH"`,
    `p, admin, """quoted""", "a""b"`,
    `p, admin, "data(", "read)"`,
    `p, admin, "a(", ")"`,
    `p, admin, keyMatch(/a, /b), GET`,
  ];

  const expectedPolicy = [
    ['admin', '/', 'GET'],
    ['admin', '/', 'POST'],
    ['admin', '/', 'PUT'],
    ['admin', '/', 'DELETE'],
    ['admin', '/', 'PATCH'],
    ['admin', '"quoted"', 'a"b'],
    ['admin', 'data(', 'read)'],
    ['admin', 'a(', ')'],
    ['admin', 'keyMatch(/a,/b)', 'GET'],
  ];

  testdata.forEach((n) => {
    Helper.loadPolicyLine(n, m);
  });

  const ast = m.model.get('p')?.get('p');
  expect(ast !== null && ast !== undefined).toBe(true);
  expect(ast?.policy?.length === expectedPolicy.length).toBe(true);
  expect(ast?.policy).toEqual(expectedPolicy);
});

test('BracketAwareCsvParser counts brackets of every field from a custom parser', () => {
  const custom: IPolicyParser = {
    parse: (line) => (line ? [line.split(';').map((field) => field.trim())] : null),
  };
  expect(new BracketAwareCsvParser(custom).parse('p; admin; keyMatch(/a; /b); GET')).toEqual([['p', 'admin', 'keyMatch(/a,/b)', 'GET']]);

  class UpperCaseParser extends BasicCsvParser {
    parse(line: string): string[][] | null {
      return super.parse(line.toUpperCase());
    }
  }
  expect(new BracketAwareCsvParser(new UpperCaseParser()).parse('p, admin, "keyMatch(/a, /b)"')).toEqual([
    ['P', 'ADMIN', 'KEYMATCH(/A, /B)'],
  ]);
});

test('Helper.loadPolicyLine rejects a rule without a policy type', () => {
  const m = newModel();
  m.loadModelFromText(`
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = r.sub == p.sub && r.obj == p.obj && r.act == p.act
  `);

  expect(() => Helper.loadPolicyLine(', bob, data2, write', m)).toThrow('missing policy type');
  expect(() => Helper.loadPolicyLine('"", bob, data2, write', m)).toThrow('missing policy type');
  Helper.loadPolicyLine('   ', m);
  expect(m.model.get('p')?.get('p')?.policy).toEqual([]);
});
