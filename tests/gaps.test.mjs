// What nobody checked is searched again, for at most two rounds, and the rest stays visible.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { claims, finders, quadraticRegex, reports, rules } from './answers.mjs'
import { assess } from './harness.mjs'

const sample = 'quadratic-regex' // one share of two regexes for each finder of resource exhaustion, one of two items for injection
const regexes = n => `import re\n${'re.compile("a+$")\n'.repeat(n)}`
const everything = finders({})
const ids = share => share.items.map(item => item.id)
const labels = (run, agent, pattern = /gap/) => run.calls.filter(call => call.agent === agent && pattern.test(call.label)).map(call => call.label)
const slug = { ...quadraticRegex, title: 'No limit on the slug', line: 9, symbol: 'SLUG' }

/** A finder that answers `first` for the finders named there, `gap` in the gap rounds, and otherwise checks everything. */
const search = (first, gap = everything) => request => {
  const answer = /-gap-/.test(request.label) ? gap : request.label in first ? first[request.label] : everything
  return typeof answer === 'function' ? answer(request) : answer
}
/** Checks the items of its share for which `keep` holds. */
const checks = keep => ({ share }) => ({ checked: [...new Set(ids(share))].sort().filter((_, i) => keep(i)), findings: [] })

test('when everything is checked, there is no further round', async t => {
  const run = await assess(t, { sample, agents: { finder: reports(quadraticRegex), refuter: rules('likely') } })
  assert.deepEqual(labels(run, 'finder'), [])
  assert.equal(run.findings.coverage.gap_rounds, 0)
  assert.equal(run.calls.length, 10 + 3)
  assert.match(run.report, /Further rounds .*: 0$/m)
})

test('unchecked items are searched again, and a new finding is refuted, rated and reported like the first ones', async t => {
  const run = await assess(t, { sample, agents: {
    finder: search({
      'resource-exhaustion-1': request => ({ ...checks(i => i === 0)(request), findings: [quadraticRegex] }),
      'resource-exhaustion-2': checks(i => i === 0),
    }, request => ({ ...everything(request), findings: [slug] })),
    refuter: rules('confirmed'),
  } })
  // Both finders had the same two items, so one gap finder is enough.
  assert.deepEqual(labels(run, 'finder'), ['resource-exhaustion-gap-1'])
  const { prompt } = run.calls.find(call => call.label === 'resource-exhaustion-gap-1')
  const [done, left] = run.inventory.items.filter(item => item.kind === 'regex').map(item => item.id).sort()
  assert.ok(prompt.includes(done) && !prompt.includes(left))
  assert.doesNotMatch(prompt, /Quadratic regex on the comment text/)

  const [again] = run.calls.filter(call => call.label === 'refuter-gap-1-1')
  assert.deepEqual(claims(again.prompt).map(claim => claim.title), [slug.title])
  assert.equal(run.calls.filter(call => call.agent === 'rater').length, 1)
  assert.deepEqual(run.findings.findings.map(f => [f.title, f.status, f.severity.level, f.reported_by]), [
    [quadraticRegex.title, 'confirmed', 'medium', ['resource-exhaustion-1']],
    [slug.title, 'confirmed', 'medium', ['resource-exhaustion-gap-1']],
  ])
  assert.match(run.report, /^### No limit on the slug$/m)
  const { checked, checks: needed, gap_rounds } = run.findings.coverage
  assert.deepEqual([checked, needed, gap_rounds], [4, 4, 1])
})

test('a gap finder that reports a known weakness of the first round adds a report, not a finding', async t => {
  const agents = verdict => ({
    finder: search({
      'resource-exhaustion-1': { checked: [], findings: [quadraticRegex] }, 'resource-exhaustion-2': { checked: [], findings: [] },
    }, request => ({ ...everything(request), findings: [{ ...quadraticRegex, title: 'Same place, other words' }] })),
    refuter: ({ prompt }) => ({ verdicts: claims(prompt).map(({ ref, title }) => ({
      ref, defence: 'none', reason: 'Seen.', verdict: title === quadraticRegex.title ? 'confirmed' : verdict,
    })) }),
  })
  const same = await assess(t, { sample, agents: agents('confirmed') })
  assert.deepEqual(same.findings.findings.map(f => f.reported_by), [['resource-exhaustion-1', 'resource-exhaustion-gap-1']])
  // A refuted repetition does not take the first report along.
  const other = await assess(t, { sample, agents: agents('refuted') })
  assert.deepEqual(other.findings.findings.map(f => f.status).sort(), ['confirmed', 'refuted'])
})

test('the search stops after two extra rounds, and what is still unchecked is in the report', async t => {
  const run = await assess(t, { sample, agents: {
    finder: search({ 'injection-1': { checked: [], findings: [] } }, { checked: ['database-0123456789'], findings: [] }),
  } })
  assert.deepEqual(labels(run, 'finder'), ['injection-gap-1', 'injection-gap-2'])
  assert.deepEqual(run.findings.coverage.unchecked.map(item => [item.perspective, item.assigned]), [['injection', true], ['injection', true]])
  assert.match(run.report, /^- .*\(perspective injection\): .*`json\.py:4`/m)
})

test('a second round looks only at what the first one left', async t => {
  const run = await assess(t, { files: { 'app.py': regexes(10) }, agents: {
    finder: search({ 'resource-exhaustion-1': checks(i => i < 4), 'resource-exhaustion-2': checks(i => i < 4) },
      request => checks(i => i < 7 || request.label.endsWith('2'))(request)),
  } })
  assert.deepEqual(labels(run, 'finder'), ['resource-exhaustion-gap-1', 'resource-exhaustion-gap-2'])
  const done = run.calls.filter(call => /-gap-/.test(call.label)).map(call => run.inventory.items.filter(item => call.prompt.includes(item.id)).length)
  assert.deepEqual(done, [4, 7])
  assert.deepEqual(run.findings.coverage.unchecked, [])
})

test('the whole share of a finder that failed is searched again first', async t => {
  // More perspectives with gaps than one round has finders; the failed one has no items at all.
  const few = checks(i => i > 0)
  const run = await assess(t, { files: { 'app.py': '@app.get("/")\ndef index(): ...\n@app.post("/")\ndef add(): ...\n' }, agents: {
    finder: search({
      'authorization-1': few, 'authorization-2': few, 'injection-1': few, 'business-logic-1': few,
      'resource-exhaustion-1': few, 'resource-exhaustion-2': null, 'secrets-1': null,
    }, request => request.label.startsWith('secrets') ? { checked: [], findings: [{ ...slug, file: 'app.py', line: 2 }] } : everything(request)),
    refuter: rules('likely'),
  } })
  const first = labels(run, 'finder', /-gap-1/)
  assert.equal(first.length, 3)
  assert.deepEqual(first.slice(0, 2), ['resource-exhaustion-gap-1', 'secrets-gap-1'])
  const { prompt } = run.calls.find(call => call.label === 'resource-exhaustion-gap-1')
  assert.ok(run.inventory.items.every(item => !prompt.includes(item.id)))
  assert.equal(labels(run, 'finder', /-gap-2/).length, 2)
  assert.deepEqual(run.findings.coverage.unchecked, [])
  assert.deepEqual(run.findings.findings.map(f => f.reported_by), [['secrets-gap-1']])
  assert.match(run.report, /^- secrets: .*2 finders, 1 failed$/m)
})

test('gap agents that fail lose nothing and are gaps', async t => {
  const run = await assess(t, { sample, agents: {
    finder: search({ 'injection-1': null, 'resource-exhaustion-2': request => ({ ...everything(request), findings: [quadraticRegex] }) },
      request => request.label.endsWith('1') ? null : { checked: ids(request.share), findings: [{ ...slug, cwe: 'CWE-502' }] }),
    refuter: request => request.label.startsWith('refuter-gap') ? null : rules('confirmed')(request),
  } })
  assert.deepEqual(run.findings.gaps.map(gap => [gap.phase, gap.detail.split(' ')[0]]), [
    ['Find', 'injection-1'], ['Gaps', 'injection-gap-1'], ['Gaps', 'refuter-gap-2-1'],
  ])
  assert.deepEqual(run.findings.findings.map(f => f.refutation.result), ['upheld', 'unverified'])
  assert.deepEqual(run.findings.coverage.unchecked, [])
})

test('what the limit on finders left out is searched too, application code before test code', async t => {
  const run = await assess(t, { files: {
    'tests/test_a.py': regexes(800), 'app.py': '@app.get("/")\ndef index(): ...\n',
  }, agents: { finder: search({ 'authorization-2': null, 'injection-1': { checked: [], findings: [] } }) } })
  const { size } = run.args
  assert.equal(size.checks_not_assigned, 502)
  assert.deepEqual(labels(run, 'finder'), ['authorization-gap-1', 'injection-gap-1', 'resource-exhaustion-gap-1',
    'resource-exhaustion-gap-2a', 'resource-exhaustion-gap-2b', 'resource-exhaustion-gap-2c'])
  assert.deepEqual(run.findings.coverage.unchecked, [])
  assert.ok(run.calls.length <= size.agents_at_most)
})

test('gap rounds have limits, and the approved size covers them', async t => {
  const many = Array.from({ length: 40 }, (_, i) => ({ ...slug, title: `Finding ${i}`, line: i + 1, cwe: `CWE-${2000 + i}` }))
  const run = await assess(t, { files: { 'app.py': regexes(1900), 'more.py': regexes(1900) }, agents: {
    finder: request => ({ checked: ids(request.share).slice(0, 1), findings: /1a?$/.test(request.label) ? many : [] }), refuter: rules('likely'),
  } })
  for (const round of [1, 2]) {
    assert.equal(labels(run, 'finder', new RegExp(`-gap-${round}`)).length, 3)
    assert.ok(labels(run, 'refuter', new RegExp(`-gap-${round}-`)).length <= 2)
  }
  assert.ok(run.calls.length >= run.args.size.agents_at_least && run.calls.length <= run.args.size.agents_at_most)
  assert.ok(run.calls.filter(call => call.agent === 'finder').every(call => call.prompt.length < 15_000))
  assert.equal(run.findings.coverage.unchecked.length + run.findings.coverage.checked, 3800)
})
