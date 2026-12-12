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

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { DefaultFilteredAdapter, FileAdapter, FileSystem, Filter, newEnforcer, newModel } from '../../src';

const modelText = `[request_definition]
r = sub, obj, act
[policy_definition]
p = sub, obj, act
[role_definition]
g = _, _
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
`;

function memoryFileSystem(files: Map<string, string>): FileSystem {
  return {
    readFileSync(path: string): Buffer {
      return Buffer.from(files.get(path) ?? '');
    },
    writeFileSync(path: string, text: string): void {
      files.set(path, text);
    },
  };
}

test('savePolicy keeps fields with commas in one field', async () => {
  const files = new Map<string, string>([['policy.csv', '']]);
  const e = await newEnforcer(newModel(modelText), new FileAdapter('policy.csv', memoryFileSystem(files)));
  await e.addPolicy('bob', 'data1, write', 'read');
  await e.addPolicy('dave', 'say "hi"', 'read');
  await e.addGroupingPolicy('carol', 'admin, staff');
  await e.savePolicy();

  const e2 = await newEnforcer(newModel(modelText), new FileAdapter('policy.csv', memoryFileSystem(files)));
  expect(await e2.getPolicy()).toEqual([
    ['bob', 'data1, write', 'read'],
    ['dave', 'say "hi"', 'read'],
  ]);
  expect(await e2.getGroupingPolicy()).toEqual([['carol', 'admin, staff']]);
  await expect(e2.enforce('bob', 'data1', 'write')).resolves.toBe(false);
});

test('savePolicy keeps the double quotes of a field', async () => {
  const files = new Map<string, string>([['policy.csv', '']]);
  const e = await newEnforcer(newModel(modelText), new FileAdapter('policy.csv', memoryFileSystem(files)));
  await e.addPolicy('alice', '"quoted"', 'read');
  await e.addPolicy('bob', '"', 'read');
  await e.addPolicy('carol', 'a""b', 'read');
  await e.savePolicy();

  const e2 = await newEnforcer(newModel(modelText), new FileAdapter('policy.csv', memoryFileSystem(files)));
  expect(await e2.getPolicy()).toEqual([
    ['alice', '"quoted"', 'read'],
    ['bob', '"', 'read'],
    ['carol', 'a""b', 'read'],
  ]);
});

test('savePolicy keeps fields with unbalanced brackets', async () => {
  const files = new Map<string, string>([['policy.csv', '']]);
  const e = await newEnforcer(newModel(modelText), new FileAdapter('policy.csv', memoryFileSystem(files)));
  await e.addPolicy('alice', 'data(', 'read');
  await e.addPolicy('bob', 'a)', '(b');
  await e.addPolicy('dave', 'keyMatch(/a/:id)', 'read');
  await e.addPolicy('erin', 'a)(b', 'read');
  await e.addGroupingPolicy('carol', ':)');
  await e.savePolicy();
  expect(files.get('policy.csv')).toContain('p, dave, keyMatch(/a/:id), read');

  const e2 = await newEnforcer(newModel(modelText), new FileAdapter('policy.csv', memoryFileSystem(files)));
  expect(await e2.getPolicy()).toEqual([
    ['alice', 'data(', 'read'],
    ['bob', 'a)', '(b'],
    ['dave', 'keyMatch(/a/:id)', 'read'],
    ['erin', 'a)(b', 'read'],
  ]);
  expect(await e2.getGroupingPolicy()).toEqual([['carol', ':)']]);
});

test('savePolicy rejects fields with line breaks', async () => {
  const files = new Map<string, string>([['policy.csv', 'p, alice, data1, read']]);
  const e = await newEnforcer(newModel(modelText), new FileAdapter('policy.csv', memoryFileSystem(files)));
  await e.addPolicy('bob', 'data2\np, eve, data1', 'read');
  await expect(e.savePolicy()).rejects.toThrow();
  await e.removePolicy('bob', 'data2\np, eve, data1', 'read');
  await e.addGroupingPolicy('bob', 'admin\r\ng, eve');
  await expect(e.savePolicy()).rejects.toThrow();
  expect(files.get('policy.csv')).toEqual('p, alice, data1, read');
});

test('loadFilteredPolicy keeps the rules that match the filter', async () => {
  const file = path.join(os.tmpdir(), `casbin_node_filter_${process.pid}.csv`);
  fs.writeFileSync(file, 'p, alice, data1, read\np, bob, data2, write\np, "bob, jr", data3, read\ng, bob, alice\ng, carol, admin\n');
  try {
    const e = await newEnforcer(newModel(modelText), new DefaultFilteredAdapter(file));
    const filter = new Filter();
    filter.p = ['bob'];
    filter.g = ['', 'admin'];
    await e.loadFilteredPolicy(filter);
    expect(await e.getPolicy()).toEqual([['bob', 'data2', 'write']]);
    expect(await e.getGroupingPolicy()).toEqual([['carol', 'admin']]);

    filter.p = ['bob, jr'];
    filter.g = [];
    await e.loadFilteredPolicy(filter);
    expect(await e.getPolicy()).toEqual([['bob, jr', 'data3', 'read']]);
  } finally {
    fs.unlinkSync(file);
  }
});

test('loadPolicy skips duplicate rules', async () => {
  const text = 'p, alice, data1, read\np, bob, data2, write\np, alice, data1, read\ng, bob, alice\ng, bob, alice\n';
  const files = new Map<string, string>([['policy.csv', text]]);
  const e = await newEnforcer(newModel(modelText), new FileAdapter('policy.csv', memoryFileSystem(files)));
  expect(await e.getPolicy()).toEqual([
    ['alice', 'data1', 'read'],
    ['bob', 'data2', 'write'],
  ]);
  expect(await e.getGroupingPolicy()).toEqual([['bob', 'alice']]);
  await expect(e.removePolicy('alice', 'data1', 'read')).resolves.toBe(true);
  await expect(e.enforce('alice', 'data1', 'read')).resolves.toBe(false);

  const file = path.join(os.tmpdir(), `casbin_node_duplicates_${process.pid}.csv`);
  fs.writeFileSync(file, text);
  try {
    const fe = await newEnforcer(newModel(modelText), new DefaultFilteredAdapter(file));
    const filter = new Filter();
    filter.p = ['alice'];
    await fe.loadFilteredPolicy(filter);
    expect(await fe.getPolicy()).toEqual([['alice', 'data1', 'read']]);
  } finally {
    fs.unlinkSync(file);
  }
});

test('loadPolicy rejects a rule without a policy type and keeps the previous rules', async () => {
  const files = new Map<string, string>([['policy.csv', 'p, alice, data1, read\ng, bob, admin\np, admin, data2, write']]);
  const e = await newEnforcer(newModel(modelText), new FileAdapter('policy.csv', memoryFileSystem(files)));

  files.set('policy.csv', 'p, carol, data3, read\n, bob, data2, write');
  await expect(e.loadPolicy()).rejects.toThrow('missing policy type');
  expect(await e.getPolicy()).toEqual([
    ['alice', 'data1', 'read'],
    ['admin', 'data2', 'write'],
  ]);
  expect(await e.getGroupingPolicy()).toEqual([['bob', 'admin']]);
  await expect(e.enforce('bob', 'data2', 'write')).resolves.toBe(true);
  await expect(e.enforce('carol', 'data3', 'read')).resolves.toBe(false);

  await expect(newEnforcer(newModel(modelText), new FileAdapter('policy.csv', memoryFileSystem(files)))).rejects.toThrow(
    'missing policy type'
  );
});

test('loadFilteredPolicy keeps the previous rules when loading fails', async () => {
  const file = path.join(os.tmpdir(), `casbin_node_filter_fail_${process.pid}.csv`);
  fs.writeFileSync(file, 'p, alice, data1, read\n');
  try {
    const e = await newEnforcer(newModel(modelText), new DefaultFilteredAdapter(file));

    fs.writeFileSync(file, 'p, carol, data3, read\n, bob, data2, write\n');
    const filter = new Filter();
    filter.p = ['carol'];
    await expect(e.loadFilteredPolicy(filter)).rejects.toThrow('missing policy type');
    expect(await e.getPolicy()).toEqual([['alice', 'data1', 'read']]);
  } finally {
    fs.unlinkSync(file);
  }
});
