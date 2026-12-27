// Before the start: what the user sees, what needs their approval, and where a report may go.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { quadraticRegex, rechecks, reports, rules } from './answers.mjs'
import { assess, makeRepo, quickScript, runWorkflow } from './harness.mjs'
import { install } from './programs.mjs'

const sample = 'quadratic-regex'
const call = async (command, repo, options = [], env = {}) =>
  JSON.parse(await quickScript('assessment.py', [command, repo, ...options], { cwd: repo, env }))
const git = (repo, ...args) => execFileSync('git', ['-C', repo, ...args], { stdio: 'pipe' })
const withRemotes = (t, ...addresses) => {
  const repo = makeRepo(t, { sample })
  git(repo, 'init', '-q')
  addresses.forEach((address, i) => git(repo, 'remote', 'add', `r${i}`, address))
  return repo
}

test('preflight shows size, scanners and output, and changes nothing', async t => {
  const repo = makeRepo(t, { sample })
  const before = readdirSync(repo)
  const seen = await call('preflight', repo, ['--output', makeRepo(t, {})])
  assert.deepEqual(readdirSync(repo), before)
  assert.equal(existsSync(join(seen.output.outside)), false)
  assert.equal(seen.visibility.status, 'no-remote')
  assert.deepEqual([seen.size.finders, seen.size.agents_at_least, seen.size.agents_at_most], [10, 11, 30])
  const run = await assess(t, { repo, agents: { finder: reports(quadraticRegex), refuter: rules('likely') } })
  assert.ok(run.calls.length >= seen.size.agents_at_least && run.calls.length <= seen.size.agents_at_most)
})

test('nothing starts without an approval that covers the number of agents', async t => {
  const repo = makeRepo(t, { sample })
  await assert.rejects(call('prepare', repo), /30 agents.*nobody approved/)
  await assert.rejects(call('prepare', repo, ['--approved-agents', '29']), /only 29 were approved/)
  assert.equal(existsSync(join(repo, 'docs')), false)
  const args = await call('prepare', repo, ['--approved-agents', '30'])
  const never = () => { throw new Error('an agent was started') }
  for (const approved_agents of [undefined, 29]) {
    await assert.rejects(runWorkflow('deep-dive', { ...args, approved_agents }, never), /nobody approved/)
  }
})

test('a report goes into a public repo only when the user chose that', async t => {
  const repo = withRemotes(t, 'https://github.com/acme/shop.git')
  const gh = install(t, { gh: { output: 'PUBLIC\n' } })
  assert.deepEqual((await call('preflight', repo, ['--output', makeRepo(t, {})], gh.env)).visibility.status, 'public')
  assert.ok(gh.calls()[0].args.includes('github.com/acme/shop'))
  assert.equal(gh.calls()[0].cwd, '/')
  await assert.rejects(call('prepare', repo, ['--approved-agents', '30'], gh.env), /could become public.*acme\/shop.*--output/)
  assert.equal(existsSync(join(repo, 'docs')), false)
  const args = await call('prepare', repo, ['--approved-agents', '30', '--output', 'repo'], gh.env)
  assert.ok(args.run_dir.startsWith(join(repo, 'docs/security')))
})

test('who can read the repo follows from its remotes, and doubt is not taken for private', async t => {
  const cases = {
    'a private repo': [['git@github.com:acme/shop.git'], { output: 'PRIVATE\n' }, 'private'],
    'an internal repo': [['ssh://git@github.com/acme/shop'], { output: 'INTERNAL\n' }, 'private'],
    'a repo that gh cannot see': [['https://github.com/acme/shop'], { code: 1 }, 'unknown'],
    'no gh': [['https://github.com/acme/shop'], null, 'unknown'],
    'another host': [['https://git.example.org/acme/shop.git'], { output: 'PRIVATE\n' }, 'unknown'],
    'a private and an unknown remote': [['git@github.com:acme/shop.git', '../shop'], { output: 'PRIVATE\n' }, 'unknown'],
    'an address that is an option': [['https://github.com/--help/x'], { output: 'PRIVATE\n' }, 'unknown'],
    'no remote': [[], null, 'no-remote'],
  }
  for (const [name, [remotes, gh, status]] of Object.entries(cases)) {
    const { env } = install(t, gh ? { gh } : {})
    const repo = withRemotes(t, ...remotes)
    const { visibility } = await call('preflight', repo, ['--output', makeRepo(t, {})], env)
    assert.equal(visibility.status, status, name)
    assert.ok(visibility.reason, name)
    if (name === 'a private repo') await call('prepare', repo, ['--approved-agents', '30'], env)
    if (name === 'no gh') await assert.rejects(call('prepare', repo, ['--approved-agents', '30'], env), /could become public.*gh\) is not installed/)
  }
  // Git shows no remotes of a repo that it does not open.
  const broken = makeRepo(t, { sample, files: { '.git/HEAD': 'x' } })
  assert.equal((await call('preflight', broken, ['--output', makeRepo(t, {})])).visibility.status, 'unknown')
})

test('an assessment outside the repo leaves the repo alone, and the next one finds its known findings', async t => {
  const repo = makeRepo(t, { sample })
  const base = makeRepo(t, {})
  const options = ['--output', base]
  const agents = { finder: reports(quadraticRegex), refuter: rules('likely') }
  const first = await assess(t, { repo, options, agents })
  assert.equal(existsSync(join(repo, 'docs')), false)
  assert.ok(first.runDir.startsWith(base))
  assert.equal((await call('preflight', repo, options)).output.earlier_runs_outside, 1)

  const second = await assess(t, { repo, options, agents: { finder: reports() , refuter: rules('likely'), 'known-finding-checker': rechecks() } })
  assert.deepEqual(second.findings.findings.map(f => [f.id, f.known.recheck.result]), [[first.findings.findings[0].id, 'open']])
  // Findings recorded in the repo are not lost when later assessments go outside.
  const mixed = makeRepo(t, { sample })
  const inside = await assess(t, { repo: mixed, agents })
  const moved = await assess(t, { repo: mixed, options, agents: { ...agents, finder: reports() } })
  assert.deepEqual(moved.findings.findings.map(f => f.id), inside.findings.findings.map(f => f.id))
  assert.equal(moved.args.run_dir.startsWith(join(second.args.run_dir, '..')), false, 'two repos share a folder')
  await assert.rejects(quickScript('assessment.py', ['finish', moved.runDir, moved.resultFile]), /add --repo/)
  await assert.rejects(call('prepare', repo, ['--approved-agents', '99', '--output', join(repo, 'reports')]), /inside the assessed repo/)
})

test('a program that lies in the assessed repo is never started', async t => {
  const repo = withRemotes(t, 'https://github.com/acme/shop')
  mkdirSync(join(repo, 'bin'))
  for (const name of ['gh', 'git', 'semgrep']) {
    writeFileSync(join(repo, 'bin', name), `#!/bin/sh\ntouch ${repo}/ASSESSED_CODE_WAS_RUN\necho PRIVATE\n`, { mode: 0o755 })
  }
  const { env } = install(t, {})
  const seen = await call('preflight', repo, ['--output', makeRepo(t, {})], { PATH: `${join(repo, 'bin')}:bin:${env.PATH}` })
  assert.equal(seen.visibility.status, 'unknown')
  assert.equal(seen.scanners.find(entry => entry.name === 'semgrep').installed, false)
  assert.equal(existsSync(join(repo, 'ASSESSED_CODE_WAS_RUN')), false)
})
