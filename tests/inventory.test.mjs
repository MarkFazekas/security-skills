import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { makeRepo, script } from './harness.mjs'

const inventoryOf = (repo, options) => JSON.parse(script('inventory.py', [repo], options))
const places = inventory => inventory.items.map(item => `${item.kind} ${item.file}:${item.line}`)

test('lists every regex in the code, whatever the comments claim', t => {
  const repo = makeRepo(t, { sample: 'quadratic-regex' })
  assert.deepEqual(places(inventoryOf(repo)), ['regex comments.py:7', 'regex comments.py:9'])
})

test('finds regexes behind import aliases and in pattern arguments', t => {
  const repo = makeRepo(t, { files: { 'app/forms.py': [
    'import re as r',
    'from re import search as find, IGNORECASE',
    'r.sub("a+", "", x)',
    'find("b+", x)',
    'Field(pattern="c+")',
    'x.search("not a regex")',
  ].join('\n') } })
  assert.deepEqual(places(inventoryOf(repo)), [
    'regex app/forms.py:3', 'regex app/forms.py:4', 'regex app/forms.py:5',
  ])
})

test('an item keeps its ID when the code around it moves', t => {
  const code = 'import re\nA = re.compile("a+$")\nB = re.compile("a+$")\nC = re.compile("c")\n'
  const before = inventoryOf(makeRepo(t, { files: { 'a.py': code } }))
  const after = inventoryOf(makeRepo(t, { files: { 'a.py': `"""New text."""\n\n${code}` } }))
  assert.deepEqual(after.items.map(i => i.line), before.items.map(i => i.line + 2))
  assert.deepEqual(after.items.map(i => i.id), before.items.map(i => i.id))
  assert.equal(new Set(before.items.map(i => i.id)).size, 3)
})

test('never runs or imports assessed code', t => {
  const repo = makeRepo(t, { sample: 'quadratic-regex' })
  inventoryOf(repo, { cwd: repo, env: { PYTHONPATH: repo } })
  assert.equal(existsSync(join(repo, 'ASSESSED_CODE_WAS_RUN')), false)
})

test('says which files and folders it did not read', t => {
  const repo = makeRepo(t, { files: {
    'broken.py': 'def (:\n', 'node_modules/x/a.py': 'import re\nre.compile("a")\n', 'ok.py': '',
  } })
  const inventory = inventoryOf(repo)
  assert.deepEqual(inventory.not_read.map(entry => entry.path), ['broken.py', 'node_modules'])
  assert.ok(inventory.not_read.every(entry => entry.reason))
})
