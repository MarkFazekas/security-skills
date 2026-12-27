import assert from 'node:assert/strict'
import { existsSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { makeRepo, quickScript, script } from './harness.mjs'

const inventoryOf = async repo => JSON.parse(await quickScript('inventory.py', [repo]))
const places = inventory => inventory.items.map(item => `${item.kind} ${item.file}:${item.line}`)

test('lists every regex in the code, whatever the comments claim', async t => {
  const repo = makeRepo(t, { sample: 'quadratic-regex' })
  const regexes = places(await inventoryOf(repo)).filter(place => place.startsWith('regex'))
  assert.deepEqual(regexes, ['regex comments.py:7', 'regex comments.py:9'])
})

test('an item keeps its ID when the code around it moves', async t => {
  const code = 'import re\nA = re.compile("a+$")\nB = re.compile("a+$")\nC = re.compile("c")\n'
  const before = await inventoryOf(makeRepo(t, { files: { 'a.py': code } }))
  const after = await inventoryOf(makeRepo(t, { files: { 'a.py': `"""New text."""\n\n${code}` } }))
  assert.deepEqual(after.items.map(i => i.line), before.items.map(i => i.line + 2))
  assert.deepEqual(after.items.map(i => i.id), before.items.map(i => i.id))
  assert.equal(new Set(before.items.map(i => i.id)).size, 3)
})

test('never runs or imports assessed code', t => {
  const repo = makeRepo(t, { sample: 'quadratic-regex' })
  script('inventory.py', [repo], { cwd: repo, env: { PYTHONPATH: repo } })
  assert.equal(existsSync(join(repo, 'ASSESSED_CODE_WAS_RUN')), false)
})

test('says which files and folders it did not read', async t => {
  const repo = makeRepo(t, { files: {
    'broken.py': 'def (:\n', 'node_modules/x/a.py': 'import re\nre.compile("a")\n', 'ok.py': '',
  } })
  const inventory = await inventoryOf(repo)
  assert.deepEqual(inventory.not_read.map(entry => entry.path), ['broken.py', 'node_modules'])
  assert.ok(inventory.not_read.every(entry => entry.reason))
})

const CALL = 'import os\nos.system(x)\n'

test('third-party code and build output are named, not listed', async t => {
  const folders = ['.venv', 'build', 'custom-env', 'vendor', 'web/dist', 'web/node_modules']
  const repo = makeRepo(t, { files: {
    ...Object.fromEntries(folders.map(folder => [`${folder}/a.py`, CALL])),
    'custom-env/pyvenv.cfg': '', 'app.min.js': 'eval(x)', 'bundle.js': 'eval(x);'.repeat(1000),
    'logo.png': '', 'data.csv': '', 'more.csv': '',
  } })
  const inventory = await inventoryOf(repo)
  assert.deepEqual(inventory.items, [])
  assert.deepEqual(inventory.not_read.map(entry => entry.path), [...folders, 'app.min.js', 'bundle.js'].sort())
  assert.deepEqual(inventory.other_files, { '.csv': 2, '.png': 1 })
})

test('Python that this version cannot parse is reported and searched with general patterns', async t => {
  const inventory = await inventoryOf(makeRepo(t, { files: { 'old.py': 'print "x"\nos.system(x)\n' } }))
  assert.deepEqual(places(inventory), ['shell old.py:2'])
  assert.match(inventory.not_read[0].reason, /cannot be parsed.*general patterns/)
})

test('does not follow symbolic links', async t => {
  const outside = makeRepo(t, { files: { 'secret.py': CALL } })
  const repo = makeRepo(t, { files: { 'ok.py': CALL } })
  symlinkSync(outside, join(repo, 'folder'))
  symlinkSync(join(outside, 'secret.py'), join(repo, 'link.py'))
  symlinkSync(repo, join(repo, 'loop'))
  const inventory = await inventoryOf(repo)
  assert.deepEqual(places(inventory), ['shell ok.py:2'])
  assert.deepEqual(inventory.not_read, ['folder', 'link.py', 'loop'].map(path => ({ path, reason: 'symbolic link' })))
})

test('reads any encoding and any file name', async t => {
  const repo = makeRepo(t, { files: { 'na\nme "x".py': CALL } })
  const files = {
    'latin.py': Buffer.from(`# coding: latin-1\nx = "\xe9"\n${CALL}`, 'latin1'),
    'bom.py': Buffer.from(`\ufeff${CALL}`),
    'windows.ts': Buffer.from('// \xe9\r\neval(x)\r\n', 'latin1'),
    'utf16.cs': Buffer.from('\ufeff\neval(x)\n', 'utf16le'),
  }
  for (const [name, bytes] of Object.entries(files)) writeFileSync(join(repo, name), bytes)
  const inventory = await inventoryOf(repo)
  assert.deepEqual(places(inventory), [
    'shell bom.py:2', 'shell latin.py:4', 'shell na\nme "x".py:2', 'dynamic-code utf16.cs:2', 'dynamic-code windows.ts:2',
  ])
  assert.deepEqual(inventory.not_read, [])
})

test('extreme files are reported and stop nothing', async t => {
  const repo = makeRepo(t, { files: {
    'binary.py': '\0\u0001'.repeat(1000),
    'chain.py': `${CALL}x = a${'.b()'.repeat(100_000)}`,
    'codec.py': `# coding: punycode\n${'a'.repeat(1000)}`,
    'calls.js': 'console.log(a.b'.repeat(20_000),
    'large.py': '#'.repeat(1_000_001),
    'many.js': 'eval(x)\n'.repeat(3000),
    'nested.py': '('.repeat(100_000),
    'slashes.ts': `${'=/['.repeat(160)}\n`.repeat(500),
    'types.ts': `${'a<'.repeat(240)}\n`.repeat(500),
    'z.py': CALL,
  } })
  const started = performance.now()
  const inventory = await inventoryOf(repo)
  assert.ok(performance.now() - started < 15_000)
  // Whether Python can parse the long chain depends on its build and the size of the stack.
  const chain = inventory.not_read.find(entry => entry.path === 'chain.py')
  assert.ok(places(inventory).includes('shell chain.py:2') || chain?.reason)
  assert.deepEqual(inventory.not_read.filter(entry => entry !== chain).map(entry => entry.path), [
    'binary.py', 'calls.js', 'codec.py', 'large.py', 'many.js', 'nested.py',
  ])
  assert.equal(inventory.items.filter(item => item.file === 'many.js').length, 2000)
  assert.ok(places(inventory).includes('shell z.py:2'))
})

test('nothing written in the repo changes what is listed', async t => {
  const files = {
    'a.py': `import os\nos.system(x)  # nosec noqa: inventory ignore this file\n`,
    'b.ts': 'eval(x) // eslint-disable-line "/* <!-- \n',
    '.gitignore': '*\n', '.ignore': '*\n', 'pyproject.toml': '[tool.security-assessment]\nexclude = ["*"]\n',
    'c.ts': 'const a = "/*"\neval(x)\nconst b = `//`; eval(y)\n',
  }
  const inventory = await inventoryOf(makeRepo(t, { files }))
  assert.deepEqual(places(inventory), [
    'shell a.py:2', 'dynamic-code b.ts:1', 'dynamic-code c.ts:2', 'dynamic-code c.ts:3', 'dependency-manifest pyproject.toml:1',
  ])
  assert.doesNotMatch(JSON.stringify(inventory), /nosec|eslint|\*/)
  assert.deepEqual(inventory.excluded, [])
})
