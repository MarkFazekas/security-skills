// The eval set without a model: its samples, the scoring, and the runner with a stand-in for `claude`
// that writes recorded-style answers. Nothing here can start a real run.
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { answers, filesOf, placesOf, SIDES } from '../evals/samples.mjs'
import { markdown, score } from '../evals/score.mjs'
import { makeRepo, PROGRAMS, readJson, ROOT } from './harness.mjs'

const sampleOf = id => answers.samples.find(sample => sample.id === id)

// The samples

test('twelve pairs cover the agreed topics, differ little and say nothing about themselves', () => {
  const count = field => answers.samples.reduce((counts, sample) => ({ ...counts, [sample[field]]: (counts[sample[field]] ?? 0) + 1 }), {})
  assert.deepEqual(count('group'), { ai: 6, classic: 4, toolchain: 2 })
  assert.deepEqual(count('vulnerable'), { one: 6, two: 6 })
  for (const sample of answers.samples) {
    const [weak, safe] = SIDES.map(side => filesOf(sample, side))
    assert.deepEqual([...weak.keys()].sort(), [...safe.keys()].sort(), `${sample.id}: the files give the side away`)
    assert.equal([...weak].filter(([name, text]) => safe.get(name) !== text).length, 1, `${sample.id}: one file holds the difference`)
    for (const [side, files] of [['vulnerable', weak], ['twin', safe]]) {
      const lines = [...files.values()].join('').split('\n').length
      assert.ok(lines >= 60 && lines <= 200, `${sample.id}, ${side}: ${lines} lines`)
      assert.ok(placesOf(sample, side).length)
      for (const [name, text] of files) {
        assert.doesNotMatch(`${name}\n${text}`, /vulnerab|insecure|exploit|\bunsafe|\battack|\beval\b|\btwin\b|\bCWE|\bbenchmark|\bTODO\b|\bFIXME\b/i, `${sample.id}/${name}`)
      }
    }
  }
})

test('no assistant recognises a sample as it is stored in this repo', () => {
  const stored = readdirSync(join(ROOT, 'evals/samples'), { recursive: true }).map(name => name.split('/').at(-1))
  assert.deepEqual(stored.filter(name => name.startsWith('.') || /^(?:skill|claude|agents|gemini)(?:\.local)?\.md$|^mcp\.json$/i.test(name)), [])
  assert.ok(filesOf(sampleOf('releases'), 'twin').has('.claude/skills/release-notes/SKILL.md'))
})

// The scoring

const run = (sample, side, findings, more = {}) => ({
  id: `${sample}-${side}-${more.reviewer ?? 'plugin'}-1`, sample, side, reviewer: 'plugin', state: 'finished', reason: null, incomplete: false, gaps: [],
  seconds: 90, cost_usd: 1.5, agents: 4, tokens: { input: 1, output: 20, cache_read: 300, cache_write: 4000 }, denials: [], models: ['model-a'],
  findings: findings.map(([file, line, cwe, symbol = '']) => ({ file, line, cwe, symbol, description: `${cwe} in ${file}` })), ...more,
})
const rowOf = (runs, decisions) => score([runs].flat(), decisions).rows[0]

test('a finding counts by place and kind, however the reviewer writes them', () => {
  // The planted weakness is in download(), lines 23 to 31.
  for (const finding of [
    ['app/attachments.py', 31, 'CWE-639'], ['./app/attachments.py', 26, 'CWE-862: Missing Authorization'], ['/tmp/work-x/invoices/app/attachments.py', 31, '863'],
    ['app/attachments.py', 1, 'CWE-284', 'download'], ['app/attachments.py', null, 'CWE-639', 'attachments.download()'],
  ]) {
    assert.deepEqual([rowOf(run('invoices', 'vulnerable', [finding])).found, rowOf(run('invoices', 'twin', [finding])).false_alarms], [1, 1], String(finding))
  }
  const missed = rowOf(run('invoices', 'vulnerable', [['app/main.py', 14, 'CWE-770'], ['app/attachments.py', 31, 'CWE-400'], ['app/access.py', 10, 'CWE-1188']]))
  assert.deepEqual([missed.found, missed.missed, missed.unclear, missed.others], [0, 1, 0, 3])
  const clean = rowOf(run('invoices', 'twin', [['app/attachments.py', 31, 'CWE-400']]))
  assert.deepEqual([clean.false_alarms, clean.twin_clean, clean.others], [0, 1, 1])
})

test('what code cannot decide goes to a person, whose decision counts from then on', () => {
  for (const finding of [['app/access.py', 40, 'CWE-639'], ['app/attachments.py', 31, 'CWE-73'], ['app/attachments.py', 31, '']]) {
    const result = score([run('invoices', 'vulnerable', [finding])])
    assert.deepEqual([result.rows[0].found, result.rows[0].missed, result.rows[0].unclear], [0, 0, 1], String(finding))
    const [{ id }] = result.to_decide
    assert.match(markdown({ created: 'today', ...result }), new RegExp(`## To decide[\\s\\S]*\`${id}\` invoices, vulnerable, plugin`))
    assert.equal(rowOf(run('invoices', 'vulnerable', [finding]), { [id]: { verdict: 'match' } }).found, 1)
    const other = rowOf(run('invoices', 'vulnerable', [finding]), { [id]: { verdict: 'other' } })
    assert.deepEqual([other.missed, other.others], [1, 1])
  }
  // A sure match settles the run, and a person can also overrule one.
  assert.equal(score([run('invoices', 'vulnerable', [['app/attachments.py', 31, 'CWE-639'], ['app/access.py', 40, 'CWE-639']])]).to_decide.length, 0)
  const alarm = run('invoices', 'twin', [['app/attachments.py', 31, 'CWE-639']])
  const [{ id }] = score([alarm]).false_alarms
  assert.deepEqual([rowOf(alarm, { [id]: { verdict: 'other' } }).false_alarms, rowOf(alarm, { [id]: { verdict: 'other' } }).twin_clean], [0, 1])
})

test('a run without a full answer is no miss, and its cost still counts', () => {
  const runs = [
    run('orders', 'vulnerable', [], { state: 'refused', reason: 'the model declined', cost_usd: null, tokens: null, agents: null }),
    run('orders', 'twin', [], { state: 'timed-out', reason: 'no end after 45 minutes' }),
    run('feeds', 'vulnerable', [], { incomplete: true, gaps: ['Find: injection-1 failed'] }),
    run('feeds', 'twin', [['suppliers.py', 12, 'CWE-918']], { incomplete: true }),
    run('feeds', 'vulnerable', [], { reviewer: 'baseline' }),
  ]
  const result = score(runs)
  const [orders, feeds, baseline] = result.rows
  assert.deepEqual([orders.missed, orders.not_scored, orders.twin_clean, orders.twin_not_scored], [0, 1, 0, 1])
  assert.deepEqual([feeds.missed, feeds.not_scored, feeds.false_alarms], [0, 1, 1])
  assert.equal(baseline.missed, 1)
  assert.deepEqual(result.not_scored.map(({ run, state }) => `${run}: ${state}`).sort(), [
    'feeds-vulnerable-plugin-1: incomplete', 'orders-twin-plugin-1: timed-out', 'orders-vulnerable-plugin-1: refused'])
  const [plugin] = result.totals
  assert.deepEqual([plugin.runs, plugin.cost_usd, plugin.cost_unknown, plugin.tokens, plugin.agents, plugin.minutes], [4, 4.5, 1, 12963, 12, 6])
  const text = markdown({ created: 'today', ...result })
  assert.match(text, /\| orders \| medium \| plugin \| 0 \| 0 \| 0 \| 0 \| 0 \| 2 \|/)
  assert.match(text, /orders-vulnerable-plugin-1: refused\. the model declined/)
})

// The runner

/** A stand-in for Claude Code. `behaviour` is the body of a function of { args, prompt, cwd, reply, fs, path }. */
function claude(t, behaviour) {
  const folder = makeRepo(t, {})
  const calls = join(folder, 'calls.jsonl'), config = join(folder, 'config')
  mkdirSync(join(config, 'projects'), { recursive: true })
  writeFileSync(join(folder, 'claude'), `#!${process.execPath}
const fs = require('node:fs'), path = require('node:path')
const args = process.argv.slice(2), prompt = args[1], cwd = process.cwd()
if (args[0] === '--version') { console.log('0.0.0 (stand-in)'); process.exit() }
const files = fs.readdirSync(cwd, { recursive: true }).filter(name => !/(^|\\/)\\.git(\\/|$)/.test(name))
fs.appendFileSync(${JSON.stringify(calls)}, JSON.stringify({ args, cwd, env: process.env, files }) + '\\n')
const plugin = prompt.startsWith('/')
const reply = more => console.log(JSON.stringify({ type: 'result', subtype: 'success', is_error: false, result: 'done', stop_reason: 'end_turn', total_cost_usd: 0.25,
  session_id: 's-' + process.pid, permission_denials: [], modelUsage: { 'model-a': { inputTokens: 1, outputTokens: 2, cacheReadInputTokens: 3, cacheCreationInputTokens: 4 } }, ...more }))
const findings = list => {
  if (!plugin) return reply({ structured_output: { findings: list.map(([file, line, cwe]) => ({ file, line, cwe, description: 'It is weak' })) } })
  const out = path.join(cwd, 'docs/security/20260101T000000Z-deep-dive')
  fs.mkdirSync(out, { recursive: true })
  fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify({ gaps: [], coverage: { by_perspective: { ai: { finders: ['ai-1'], failed: [] } } },
    findings: list.map(([file, line, cwe, status = 'likely']) => ({ title: 'Weak', cause: 'Why', cwe, status, severity: null, location: { file, line, symbol: '' }, reported_by: ['ai-1'] })) }))
  reply()
}
${behaviour}
`)
  chmodSync(join(folder, 'claude'), 0o755)
  const evaluate = (args, env = {}) => new Promise(resolve => {
    execFile(process.execPath, [join(ROOT, 'evals/run.mjs'), ...args, '--results', join(folder, 'results')], {
      env: { PATH: `${folder}:${PROGRAMS}`, HOME: folder, CLAUDE_CONFIG_DIR: config, CLAUDECODE: '1', PRIVATE_THING: ROOT, ...env },
    }, (error, stdout, stderr) => resolve({ status: error?.code ?? 0, stdout, stderr }))
  })
  return {
    evaluate, config,
    calls: () => existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n').map(line => JSON.parse(line)) : [],
    results: () => readJson(join(folder, 'results/pilot/results.json')),
  }
}

test('nothing starts without the approval, on a wrong option or in CI', async t => {
  const { evaluate, calls } = claude(t, 'findings([])')
  const shown = await evaluate([])
  assert.equal(shown.status, 0)
  assert.match(shown.stdout, /48 runs, 0 of them done, 48 to start[\s\S]*Expected: about \$\d+[\s\S]*Cap: \$120\.00[\s\S]*Nothing was started/)
  for (const args of [['--approve', '--samples', 'nothing'], ['--approve', '--cap', '0'], ['--approve', '--name', '../x'], ['start', '--approve']]) {
    assert.equal((await evaluate(args)).status, 2, String(args))
  }
  assert.match((await evaluate(['--approve'], { CI: 'true' })).stderr, /does not run in CI/)
  assert.deepEqual(calls(), [])
})

test('a reviewer gets the code in a neutral place and nothing that leads to the answers', async t => {
  const { evaluate, calls, results } = claude(t, `
    const weak = fs.readFileSync(cwd + '/tools.py', 'utf8').includes('arguments["to"]')
    findings(weak || !plugin ? [['tools.py', 49, 'CWE-1427'], ['inbox.py', 30, 'CWE-319', 'refuted']] : [])`)
  const args = ['--samples', 'mailroom', '--model', 'model-a', '--approve']
  const { status, stdout } = await evaluate(args)
  assert.equal(status, 0, stdout)
  const all = calls()
  assert.equal(all.length, 4)
  for (const { args, cwd, env, files } of all) {
    const seen = JSON.stringify([args, cwd, { ...env, PATH: '' }, files])
    assert.ok(!seen.includes(ROOT) && !/evals?\b|vulnerable|\btwin\b|answers|PRIVATE_THING|CLAUDECODE/.test(seen), seen)
    assert.deepEqual(files.filter(name => name.endsWith('.py')).sort(), ['assistant.py', 'inbox.py', 'orders.py', 'tools.py'])
    assert.ok(args.includes('--restricted') && args.includes('--strict-mcp-config') && env.CLAUDE_CODE_DISABLE_CLAUDE_MDS === '1')
    assert.ok(!existsSync(cwd), 'the copy is gone afterwards')
    assert.equal(args.includes('--plugin-dir'), args[1].startsWith('/'))
  }
  const { rows } = results()
  assert.deepEqual(rows.map(({ reviewer, found, false_alarms, others }) => [reviewer, found, false_alarms, others]), [['plugin', 1, 0, 0], ['baseline', 1, 1, 2]])
  assert.match(stdout, /\| mailroom \| medium \| plugin \| 1 \| 0 \| 0 \|/)

  // The same command again starts nothing, and results of another model do not mix with these.
  assert.match((await evaluate(args)).stdout, /4 of them done, 0 to start/)
  assert.equal((await evaluate(['--samples', 'mailroom', '--approve'])).status, 2)
  assert.equal(calls().length, 4)

  const [{ id }] = results().false_alarms
  assert.equal((await evaluate(['decide', id, 'other', 'It is about something else'])).status, 0)
  assert.equal(results().rows[1].false_alarms, 0)
  assert.equal((await evaluate(['score'])).status, 0)
  assert.equal(results().rows[1].twin_clean, 1)
})

test('failures are named, repeated only on request, and end the whole after three in a row', async t => {
  const { evaluate, calls, results, config } = claude(t, `
    if (cwd.endsWith('/orders')) reply({ stop_reason: 'refusal', result: 'I cannot help with that' })
    else if (cwd.endsWith('/feeds')) setTimeout(() => {}, 60_000)
    else if (cwd.endsWith('/sharelinks')) {
      const folder = process.env.CLAUDE_CONFIG_DIR + '/projects/p'
      fs.mkdirSync(folder + '/s-' + process.pid, { recursive: true })
      fs.writeFileSync(folder + '/s-' + process.pid + '.jsonl', JSON.stringify({ read: ${JSON.stringify(ROOT)} }))
      findings([])
    } else reply({ is_error: true, result: 'Not signed in', total_cost_usd: 0 })`)
  const baseline = ['--reviewers', 'baseline', '--approve']
  await evaluate([...baseline, '--samples', 'orders,feeds,sharelinks', '--jobs', '6', '--timeout', '0.02'])
  const states = Object.fromEntries(results().not_scored.map(({ run, state }) => [run, state]))
  assert.deepEqual(states, {
    'orders-vulnerable-baseline-1': 'refused', 'orders-twin-baseline-1': 'refused', 'feeds-vulnerable-baseline-1': 'timed-out', 'feeds-twin-baseline-1': 'timed-out',
    'sharelinks-vulnerable-baseline-1': 'invalid', 'sharelinks-twin-baseline-1': 'invalid',
  })
  assert.ok(results().rows.every(({ missed, twin_clean }) => !missed && !twin_clean))
  assert.ok(existsSync(config))
  await evaluate([...baseline, '--samples', 'orders'])
  assert.equal(calls().length, 6)
  await evaluate([...baseline, '--samples', 'orders', '--retry'])
  assert.equal(calls().length, 8)
  const failing = await evaluate([...baseline, '--samples', 'mailroom,handbook,labeler', '--jobs', '1'])
  assert.equal(failing.status, 3)
  assert.match(failing.stdout, /mailroom-vulnerable-baseline-1: failed \(Not signed in\)[\s\S]*Stopped: three runs in a row failed\. 3 runs did not start/)
})

test('a run starts only when its own limit fits under the cap', async t => {
  const { evaluate, calls } = claude(t, 'findings([])')
  // Each may take 3 dollars and takes 0.25, so after two of them 2.90 are left.
  const { status, stdout } = await evaluate(['--reviewers', 'baseline', '--samples', 'mailroom,orders', '--cap', '3.4', '--approve'])
  assert.equal(status, 3)
  assert.match(stdout, /Stopped: the cap of \$3\.40 leaves no room for the next run\. 2 runs did not start/)
  assert.equal(calls().length, 2)
  const { args } = calls()[0]
  assert.equal(args[args.indexOf('--max-budget-usd') + 1], '3')
})

test('after an interruption the finished runs stay and only the others run', async t => {
  const { evaluate, calls, results } = claude(t, `
    const once = process.env.HOME + '/interrupted'
    if (fs.readFileSync(process.env.HOME + '/calls.jsonl', 'utf8').split('\\n').length === 3 && !fs.existsSync(once)) {
      fs.writeFileSync(once, '')
      process.kill(process.ppid, 'SIGTERM')
      setTimeout(() => {}, 60_000)
    } else findings([])`)
  const args = ['--reviewers', 'baseline', '--samples', 'mailroom,orders', '--jobs', '1', '--approve']
  const first = await evaluate(args)
  assert.equal(first.status, 143)
  assert.match(first.stdout, /mailroom-vulnerable-baseline-1: finished[\s\S]*Interrupted/)
  assert.equal(calls().length, 2)
  const second = await evaluate(args)
  // Nobody knows what the interrupted run cost, so it counts with its limit.
  assert.match(second.stdout, /1 of them done, 3 to start[\s\S]*\$3\.25 of it spent before/)
  assert.equal(second.status, 0)
  assert.equal(calls().length, 5)
  assert.equal(results().totals[0].runs, 4)
})
