// Local probes: only on request, only on a copy, and only what was really measured decides.
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { claims, quadraticRegex, rates, rechecks, reports, rules } from './answers.mjs'
import { assess, makeRepo, readJson, script } from './harness.mjs'
import { isolationOf, preflight, probed, probes, sample, says } from './probing.mjs'

const section = (report, name) => report.split(`\n## ${name}\n`)[1].split('\n## ')[0]
const GROWTH = `import re, sys, time
sys.path.append("repo")
from comments import TRAILING_SPACE
times = []
for size in (2000, 4000, 8000):
    text = " " * size + "x"
    start = time.perf_counter()
    TRAILING_SPACE.sub("", text)
    times.append(time.perf_counter() - start)
print([round(t, 5) for t in times])
print("PROBE confirms" if times[2] > 6 * times[0] else "PROBE disproves")
`
const state = repo => readdirSync(repo, { recursive: true }).filter(file => !file.startsWith('docs')).sort()
  .map(file => [file, statSync(join(repo, file)).mtimeMs, statSync(join(repo, file)).size])

test('probes are off by default: no agent, no code, and the report says that nothing was measured', async t => {
  // A finder cannot claim a measurement either.
  const run = await assess(t, { sample, agents: { finder: reports({ ...quadraticRegex, evidence_basis: 'measured' }), refuter: rules('likely') } })
  assert.equal(run.calls.some(call => call.agent === 'prober'), false)
  assert.equal(run.findings.findings[0].evidence.basis, 'read')
  assert.match(section(run.report, 'Probes'), /^Off, so no code was run.*estimate\.$/m)
  assert.throws(() => script('probe.py', ['run', run.runDir, 'C1', '--language', 'python'], { input: says('confirms') }), /probes are off/)
  assert.equal(existsSync(join(run.runDir, 'probes')), false)
  assert.equal((await preflight(t)).probes.on, false)
})

test('a probe confirms a finding with numbers, on a copy, and can be repeated from the report', async t => {
  const repo = makeRepo(t, { sample })
  const before = state(repo)
  const run = await probed(t, probes(GROWTH), { repo })
  assert.deepEqual(state(repo), before)
  const [finding] = run.findings.findings
  assert.deepEqual([finding.status, finding.evidence.basis, finding.refutation.result, finding.probe.result], ['confirmed', 'measured', 'upheld', 'confirmed'])
  assert.match(finding.probe.output, /^\[[\d., e-]+\]\nPROBE confirms/)
  assert.equal(finding.probe.limits.seconds, 30)
  assert.ok(finding.severity)
  // Script and result are kept, and the report leads to them.
  const folder = join(run.runDir, finding.probe.folder)
  assert.equal(readFileSync(join(folder, 'probe.py'), 'utf8'), GROWTH)
  assert.equal(readJson(join(folder, 'result.json')).verdict, 'confirms')
  const shown = section(run.report, 'Probes')
  assert.match(shown, /1 finding was measured.*every number in them is an estimate/)
  assert.match(shown, new RegExp(`\`C1-1\` confirmed \`${finding.id}\``))
  assert.match(shown, /`probes\/C1-1` in the run folder, run with `python3 probe\.py`/)
  assert.match(shown, /Limits: 30 s/)
  assert.match(run.report, /\*\*Status:\*\* Confirmed \(evidence measured by `C1-1`/)
  const again = JSON.parse(script('probe.py', ['repeat', run.runDir, 'C1-1', '--repo', repo]))
  assert.equal(again.verdict, 'confirms')
  assert.equal(readdirSync(join(run.runDir, 'probes')).length, 1)
  assert.ok(run.calls.length <= run.args.size.agents_at_most)
  assert.equal(run.args.size.agents_at_most, (await preflight(t)).size.agents_at_most + 1)
})

test('a probe that disproves a finding overrides an earlier confirmation', async t => {
  const second = { ...quadraticRegex, title: 'No limit on the slug', line: 9, symbol: 'SLUG' }
  const run = await probed(t, probes(says('disproves')), { found: [quadraticRegex, second], verdict: 'confirmed', agents: {
    rater: request => ({ ...rates('high')(request), groups: [{ refs: claims(request.prompt).map(claim => claim.ref), reason: 'One change.' }] }),
  } })
  const [first, other] = run.findings.findings
  assert.deepEqual([first.status, first.refutation.result, first.severity, first.fix_deadline], ['refuted', 'refuted', null, null])
  assert.match(first.refutation.reason, /Measured by probe C1-1: The numbers say so\..*upheld.*Read in the code\./)
  assert.equal(other.status, 'confirmed')
  assert.deepEqual(run.findings.groups, [])
  assert.doesNotMatch(run.report, /^### Quadratic regex/m)
  assert.match(section(run.report, 'Refuted findings'), /Quadratic regex/)
  assert.match(section(run.report, 'Probes'), /`C1-1` disproved/)
  // The same holds for a finding that earlier assessments had open.
  const known = await assess(t, { sample, agents: { finder: reports(quadraticRegex), refuter: rules('confirmed') } })
  const next = await probed(t, probes(says('disproves')), { repo: known.repo, agents: { 'known-finding-checker': rechecks() } })
  assert.deepEqual(next.findings.findings.map(f => [f.status, f.known.recheck.result]), [['refuted', 'disproved']])
  assert.match(section(next.report, 'Known findings'), /Disproved by a probe/)
})

test('a probe gets no credentials and leaves nothing behind', async t => {
  const secret = ['ghp', '_', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('')
  process.env.PROBE_TEST_TOKEN = 'from-the-environment'
  t.after(() => delete process.env.PROBE_TEST_TOKEN)
  const run = await probed(t, probes(`import os
print(sorted(os.environ))
print(sorted(os.listdir("repo")), os.getcwd(), "${secret}", open("repo/app.py").read())
open("repo/app.py", "w").write("changed")
open(os.path.expanduser("~/x"), "w").write("x")
print("PROBE confirms")
`), { files: { 'app.py': `KEY = "${secret}"\n`, '.env': 'A=1', '.env.example': 'A=', '.npmrc': 'x', 'deploy.pem': 'x' }, found: [{ ...quadraticRegex, file: 'app.py', line: 1 }] })
  const { output } = run.findings.findings[0].probe
  assert.doesNotMatch(output, /PROBE_TEST_TOKEN|GITHUB_TOKEN|SSH_AUTH_SOCK/)
  assert.match(output, /\['\.env\.example', 'app\.py'\] \. /)
  for (const file of ['findings.json', 'report.md', 'probes/C1-1/probe.py', 'probes/C1-1/result.json']) {
    assert.ok(!readFileSync(join(run.runDir, file), 'utf8').includes(secret), file)
  }
  assert.match(readFileSync(join(run.repo, 'app.py'), 'utf8'), /^KEY/)
})

test('where the machine can cut a probe off, it reaches no network, no other file and no other process', async t => {
  const isolation = await isolationOf(t)
  if (!isolation.network || !isolation.files || !isolation.processes) return t.skip(isolation.problem)
  const repo = makeRepo(t, { sample })
  const path = repo.split('').join('" "') // the runner takes the path of the repo out of a script
  const run = await probed(t, probes(`import os, socket
server = socket.create_server(("127.0.0.1", 0))
socket.create_connection(server.getsockname(), 5)
print("localhost works")
def refused(name, action):
    try:
        action()
    except OSError as error:
        return print(name, "refused")
    raise SystemExit(f"{name} was possible")
refused("network", lambda: socket.create_connection(("192.0.2.1", 80), 5))
refused("repo", lambda: open("${path}/x", "w"))
refused("process", lambda: os.kill(${process.pid}, 0))
try:
    bytearray(3 << 30)
    raise SystemExit("memory was possible")
except MemoryError:
    print("memory refused")
print("PROBE confirms")
`), { repo })
  const { probe } = run.findings.findings[0]
  assert.match(probe.output, /localhost works\nnetwork refused\nrepo refused\nprocess refused\nmemory refused/)
  assert.deepEqual(probe.limits, {
    seconds: 30, memory_mb: 1024, file_mb: 100, network: 'cut off, except localhost', files: 'read-only outside the copy', processes: 'out of reach',
  })
  assert.equal(existsSync(join(repo, 'x')), false)
})
