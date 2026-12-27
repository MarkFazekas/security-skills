// Probes that fail, are blocked, run out of attempts or need packages.
import assert from 'node:assert/strict'
import { cpSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { claims, quadraticRegex } from './answers.mjs'
import { makeRepo, quickScript, readJson, script } from './harness.mjs'
import { probed, probes, runner, says } from './probing.mjs'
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
    const { id, verdict, output } = node('marked@4.0.1')
    assert.match(output, /^7 install --ignore-scripts .*marked@4\.0\.1\n/)
    return { probes: [{ ref: 'C1', outcome: verdict, probe: id, reason: 'x' }] }
  }, { files: { 'a.mjs': 'export const x = 7\n', 'package-lock.json': lock }, found: [{ ...quadraticRegex, file: 'a.mjs', line: 1 }] })
  assert.deepEqual(run.findings.findings[0].probe.packages, ['marked@4.0.1'])
})
