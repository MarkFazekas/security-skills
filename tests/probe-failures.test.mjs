// Probes that fail, are blocked, run out of attempts or need packages.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { cpSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { claims, quadraticRegex } from './answers.mjs'
import { makeRepo, quickScript, readJson, script } from './harness.mjs'
import { probed, probes, refusing, runner, sample, says } from './probing.mjs'
import { install } from './programs.mjs'

test('a probe that failed, was blocked or does not fit its answer changes nothing and is reported', async t => {
  const start = { found: [quadraticRegex], verdict: 'confirmed' }
  const cases = {
    'the agent was stopped by a safeguard': [null, /prober stopped without an answer/],
    'the agent says it was blocked': [({ prompt }) => ({ probes: [{ ref: claims(prompt)[0].ref, outcome: 'blocked', probe: '', reason: 'A safeguard refused.' }] }), /blocked: A safeguard refused/],
    'a claim without a run': [({ prompt }) => ({ probes: [{ ref: claims(prompt)[0].ref, outcome: 'disproves', probe: 'C1-1', reason: 'x' }] }), /no run with a result/],
    'the script failed': [probes('raise SystemExit(3)', { outcome: 'disproves' }), /ended with code 3/],
    'the script gave no verdict': [probes('print("fine")', { outcome: 'disproves' }), /last line/],
    'two verdicts': [probes(says('confirms') + says('disproves'), { outcome: 'disproves' }), /last line/],
    'the time ran out': [probes(`${says('disproves')}import time\ntime.sleep(60)\n`, { outcome: 'disproves' }, ['--seconds', '1']), /stopped after 1 seconds/],
    'the answer contradicts the run': [probes(says('confirms'), { outcome: 'disproves' }), /contradict/],
    'the runs contradict each other': [request => {
      runner(request.prompt)(claims(request.prompt)[0].ref, says('confirms'))
      return probes(says('disproves'))(request)
    }, /contradict/],
    'a package that the repo does not pin': [probes(says('disproves'), {}, ['--install', 'left-pad==1.0.0']), /not pinned/],
  }
  for (const [name, [prober, reason]] of Object.entries(cases)) {
    const run = await probed(t, prober, start)
    const [finding] = run.findings.findings
    assert.deepEqual([finding.status, finding.evidence.basis, finding.probe], ['confirmed', 'read', null], name)
    const gaps = run.findings.gaps.filter(gap => gap.phase === 'Probes')
    assert.ok(gaps.some(gap => reason.test(gap.detail)), `${name}: ${JSON.stringify(gaps)}`)
    assert.match(run.report, /Gap in phase Probes/, name)
  }
})

test('the number of probes is limited, and a changed record decides nothing', async t => {
  const run = await probed(t, ({ prompt }) => {
    const [{ ref }] = claims(prompt)
    const probe = runner(prompt)
    for (let i = 0; i < 3; i++) probe(ref, says('disproves'))
    assert.throws(() => probe(ref, says('disproves')), /had its 3 probes/)
    assert.throws(() => probe('../x', says('disproves')), /not a reference/)
    return { probes: [{ ref, outcome: 'disproves', probe: `${ref}-3`, reason: 'Measured.' }] }
  })
  assert.equal(run.findings.findings[0].status, 'refuted')
  for (const [name, change] of Object.entries({ 'no limits': { limits: null }, 'another state': { state: 'failed' }, 'no JSON': null })) {
    const repo = makeRepo(t, {})
    cpSync(run.repo, repo, { recursive: true })
    const runDir = run.runDir.replace(run.repo, repo)
    for (const id of ['C1-1', 'C1-2', 'C1-3']) {
      const path = join(runDir, 'probes', id, 'result.json')
      writeFileSync(path, change ? JSON.stringify({ ...readJson(path), ...change }) : '{')
    }
    await quickScript('assessment.py', ['finish', runDir])
    const findings = readJson(join(runDir, 'findings.json'))
    assert.equal(findings.findings[0].status, 'likely', name)
    assert.ok(findings.gaps.some(gap => /probe C1-1 is not usable/.test(gap.detail)), name)
  }
})

test('Node.js scripts work, and packages come pinned and without their own scripts', async t => {
  const programs = install(t, {})
  const bin = programs.env.PATH.split(':')[0]
  writeFileSync(join(bin, 'npm'), '#!/bin/sh\necho "$@" > "$HOME/arguments"\n', { mode: 0o755 })
  writeFileSync(join(bin, 'node'), `#!/bin/sh\nexec ${process.execPath} "$@"\n`, { mode: 0o755 })
  const lock = JSON.stringify({ packages: { 'node_modules/marked': { version: '4.0.1' } } }, null, 1)
  const run = await probed(t, ({ prompt }) => {
    const [, runDir, repo] = prompt.match(/ run "([^"]+)" <ref> --repo "([^"]+)"/)
    const node = (...packages) => JSON.parse(script('probe.py', ['run', runDir, 'C1', '--repo', repo, '--language', 'node',
      ...packages.flatMap(name => ['--install', name])], { env: programs.env, input: 'import fs from "node:fs"\nimport { x } from "./repo/a.mjs"\nconsole.log(x, fs.readFileSync(process.env.HOME + "/arguments", "utf8"))\nconsole.log("PROBE confirms")\n' }))
    assert.match(node('marked@4.0.2').problem, /not pinned/)
    assert.match(node('marked@https://evil.example/x.tgz').problem, /exact version/)
    const record = node('marked@4.0.1')
    assert.equal(record.state, 'measured', JSON.stringify(record))
    const { id, verdict, output } = record
    assert.match(output, /^7 install --ignore-scripts .*marked@4\.0\.1\n/)
    return { probes: [{ ref: 'C1', outcome: verdict, probe: id, reason: 'x' }] }
  }, { files: { 'a.mjs': 'export const x = 7\n', 'package-lock.json': lock }, found: [{ ...quadraticRegex, file: 'a.mjs', line: 1 }] })
  assert.deepEqual(run.findings.findings[0].probe.packages, ['marked@4.0.1'])
})

test('a machine that allows namespaces but refuses the next step is recognised, and probes run there as if nothing was tried', async t => {
  const through = await refusing(t)
  if (!through) return t.skip('this machine can neither refuse nor simulate it')
  const repo = makeRepo(t, { sample })
  const { probes: seen } = JSON.parse(script('assessment.py', ['preflight', repo, '--probes'], { through }))
  assert.deepEqual([seen.isolation.network, seen.isolation.files, seen.isolation.processes], [false, false, false])
  assert.match(seen.isolation.problem, /setgroups.*this system/)
  const prepare = (...options) => script('assessment.py', ['prepare', repo, '--approved-agents', '99', ...options], { through })
  assert.throws(() => prepare('--probes'), /Ask the user/)
  const { run_dir: runDir } = JSON.parse(prepare('--probes', 'open-network'))
  const programs = install(t, {})
  writeFileSync(join(programs.env.PATH.split(':')[0], 'node'), `#!/bin/sh\nexec ${process.execPath} "$@"\n`, { mode: 0o755 })
  const run = (language, input) => JSON.parse(script('probe.py', ['run', runDir, 'C1', '--repo', repo, '--language', language], { through, input, env: programs.env }))
  const records = [
    run('python', `import os, socket
server = socket.create_server(("127.0.0.1", 0))
socket.create_connection(server.getsockname(), 5)
print("user", os.getuid(), "localhost works")
print("PROBE confirms")
`),
    run('node', `import net from 'node:net'
const server = net.createServer().listen(0, '127.0.0.1', () => net.connect(server.address().port, '127.0.0.1', () => {
  console.log('user', process.getuid(), 'localhost works')
  console.log('PROBE confirms')
  process.exit()
}))
`),
  ]
  // The simulation makes its user the administrator of a namespace.
  const user = through.length ? 0 : process.getuid()
  for (const record of records) {
    assert.equal(record.state, 'measured', JSON.stringify(record))
    assert.equal(record.output, `user ${user} localhost works\nPROBE confirms\n`)
    assert.deepEqual([record.limits.network, record.limits.files, record.limits.processes], ['not cut off', 'not protected', 'in reach'])
  }
})

test('a package is accepted in every common form of a pin, and nothing else is', async t => {
  const hash = `--hash=sha256:${'0'.repeat(64)}`
  const files = {
    'app.py': 'x = 1\n',
    'requirements.txt': `pyjwt[crypto]==2.15.1 ; python_version >= "3.8" \\\n    ${hash}\nTyping_Extensions==4.1.0  # why\nrange>=1.0.0\nstar==1.*\n# old==1.0.0\n`,
    'pyproject.toml': '[project]\ndependencies = ["zope.interface == 6.0", "sixth[a,b]==6.1; python_version>\'3\'"]\n[tool.poetry.dependencies]\nrich = "13.0.0"\nhttpx = { version = "==0.27.0", extras = ["http2"] }\nloose = "^2.0.0"\n',
    'api/uv.lock': '[[package]]\nname = "flask"\nversion = "3.1.0"\nsource = { registry = "https://pypi.org/simple" }\n',
    'api/poetry.lock': '[[package]]\nname = "werkzeug"\nversion = "3.0.1"\n',
    'api/Pipfile.lock': JSON.stringify({ default: { jinja2: { hashes: [hash, hash, hash, hash], version: '==3.1.4' } } }),
    'package.json': JSON.stringify({ dependencies: { exact: '1.0.0', ranged: '^4.0.0' } }),
    'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a/node_modules/@scope/deep': { version: '2.0.0-beta.1' } } }),
    'web/pnpm-lock.yaml': "packages:\n\n  '@scope/pnpm@3.0.0(react@18.2.0)':\n    resolution: {}\n  /older@3.1.0:\n    resolution: {}\n",
    'web/yarn.lock': 'yarned@^4.0.0, yarned@~4.0.1:\n  version "4.0.2"\n\n"@scope/berry@npm:^5.0.0":\n  version: 5.0.1\n',
  }
  const repo = makeRepo(t, { files })
  const isolated = JSON.parse(script('assessment.py', ['prepare', repo, '--approved-agents', '99', '--probes', 'open-network']))
  // A Python without pip, so that the stand-in for uv is asked and nothing is fetched.
  const python = makeRepo(t, {})
  execFileSync('python3', ['-m', 'venv', '--without-pip', python])
  const programs = install(t, {})
  const bin = programs.env.PATH.split(':')[0]
  for (const name of ['uv', 'npm']) writeFileSync(join(bin, name), '#!/bin/sh\necho "$@" > "$HOME/arguments"\ncat constraints.txt >> "$HOME/arguments" 2>/dev/null || true\n', { mode: 0o755 })
  // Like the stand-in of a version manager, which fails without the settings of the user.
  const shims = makeRepo(t, {})
  writeFileSync(join(shims, 'uv'), '#!/bin/sh\nexit 127\n', { mode: 0o755 })
  programs.env.PATH = `${shims}:${programs.env.PATH}`
  writeFileSync(join(bin, 'node'), `#!/bin/sh\nexec ${process.execPath} "$@"\n`, { mode: 0o755 })
  const sources = {
    python: 'import os\nprint(open(os.path.expanduser("~/arguments")).read())\nprint("PROBE confirms")\n',
    node: 'import fs from "node:fs"\nconsole.log(fs.readFileSync(process.env.HOME + "/arguments", "utf8"))\nconsole.log("PROBE confirms")\n',
  }
  let runs = 0
  const run = (language, ...packages) => JSON.parse(script('probe.py', ['run', isolated.run_dir, `C${1 + Math.floor(runs++ / 3)}`, '--repo', repo,
    '--language', language, ...packages.flatMap(name => ['--install', name])], {
    env: programs.env, input: sources[language], through: ['/bin/sh', '-c', 'mine=$1; shift 2; exec "$mine" "$@"', 'sh', join(python, 'bin/python')],
  }))

  const accepted = {
    python: { given: ['pyjwt[crypto]==2.15.1', 'typing-extensions==4.1.0', 'Zope_Interface==6.0', 'sixth[a, b]==6.1', 'rich==13.0.0', 'httpx==0.27.0', 'Flask==3.1.0', 'werkzeug==3.0.1', `Jinja2 == 3.1.4 ; python_version > "3" ${hash}`],
      passed: ['pyjwt[crypto]==2.15.1', 'typing-extensions==4.1.0', 'Zope_Interface==6.0', 'sixth[a,b]==6.1', 'rich==13.0.0', 'httpx==0.27.0', 'Flask==3.1.0', 'werkzeug==3.0.1', 'Jinja2==3.1.4'] },
    node: { given: ['exact@1.0.0', '@scope/deep@2.0.0-beta.1', '@scope/pnpm@3.0.0', 'older@3.1.0', 'yarned@4.0.2', '@scope/berry@5.0.1'] },
  }
  for (const [language, { given, passed = given }] of Object.entries(accepted)) {
    const record = run(language, ...given)
    assert.equal(record.state, 'measured', JSON.stringify(record))
    assert.ok(record.output.replace(/\s+/g, ' ').includes(passed.join(' ')), record.output)
  }
  const { output } = run('python', 'flask==3.1.0')
  assert.match(output, /^werkzeug==3\.0\.1$/m) // what flask needs comes in the pinned version
  assert.doesNotMatch(output, /--no-deps/)

  const refused = {
    python: { 'range==1.0.0': /pins no version/, 'star==1.0': /pins no version/, 'old==1.0.0': /pins no version/, 'loose==2.0.0': /pins no version/, 'flask==3.1.1': /pins 3\.1\.0\. Use that/,
      'flask': /Accepted is name==version or name\[extra\]==version/, 'flask>=3.1.0': /Accepted is/, './repo': /Accepted is/, 'flask @ https://example.com/x.whl': /Accepted is/, '--index-url=https://example.com': /Accepted is/ },
    node: { 'ranged@4.0.0': /pins no version/, 'exact@latest': /Accepted is/, 'https://example.com/x.tgz': /Accepted is/, 'exact@npm:other@1.0.0': /Accepted is/ },
  }
  for (const [language, cases] of Object.entries(refused)) {
    for (const [name, problem] of Object.entries(cases)) {
      const record = JSON.parse(script('probe.py', ['run', isolated.run_dir, `C${1 + Math.floor(runs++ / 3)}`, '--repo', repo, '--language', language,
        `--install=${name}`], { env: programs.env, input: sources[language] }))
      assert.equal(record.state, 'blocked', name)
      assert.match(record.problem, problem, name)
    }
  }
})
