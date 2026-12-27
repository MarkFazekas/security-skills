// Findings keep their ID between assessments, and in doubt they stay apart.
import assert from 'node:assert/strict'
import { renameSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { ratesByTitle, rechecks, rules } from './answers.mjs'
import { CODE, SQL, FIXED, sql, byTitle, section, only, edit, first, again, old, copy, each } from './history.mjs'

test('a finding that is found again keeps its ID, its first day and its deadline when the code moves', async t => {
  const before = await first(t, { change: old, rater: ratesByTitle({ 'SQL injection in order': 'high' }) })
  assert.equal(before.findings.findings[0].known, null)
  edit(before.repo, code => `# new\n# lines\n${code.replace('    return query', '        return query')}`)
  const run = await again(t, before, {
    found: [sql({ line: 10, title: 'Other words' })], rater: ratesByTitle({ 'Other words': 'high' }),
  })
  const finding = only(run)
  assert.equal(finding.id, before.findings.findings[0].id)
  assert.deepEqual([finding.first_seen, finding.fix_deadline, finding.location.line], ['2026-01-10', '2026-02-09', 10])
  assert.equal(finding.known.found_again, true)
  assert.match(run.report, /\*\*First seen:\*\* 2026-01-10/)
  assert.match(section(run.report, 'Known findings'), new RegExp(`\`${finding.id}\` Still open, found again, first seen 2026-01-10`))
})

test('a known finding is recognised by more than its ID', { concurrency: 6 }, async t => {
  const start = await first(t)
  const cases = {
    'the line was edited': [code => code.replace('SELECT *', 'SELECT id, total'), sql()],
    'an identical line was added above': [code => code.replace('def order', `def copy(number):\n    ${SQL}\n\ndef order`), sql({ line: 11 })],
    'the finder pointed at another symbol': [code => code, sql({ symbol: 'query' })],
  }
  await each(t, cases, async (t, [change, found]) => {
    const before = copy(t, start)
    edit(before.repo, change)
    assert.equal(only(await again(t, before, { found: [found] })).id, before.findings.findings[0].id)
  })
  await t.test('the file was renamed', async t => {
    const before = copy(t, start)
    renameSync(join(before.repo, 'app.py'), join(before.repo, 'orders.py'))
    const finding = only(await again(t, before, { found: [sql({ file: 'orders.py' })] }))
    assert.deepEqual([finding.id, finding.location.file], [before.findings.findings[0].id, 'orders.py'])
  })
})

test('in doubt a known and a new finding stay apart and name each other', { concurrency: 6 }, async t => {
  const start = await first(t)
  const cases = {
    'another kind of weakness on the line': [code => code, sql({ cwe: 'CWE-862', title: 'No login' })],
    'a copy of the line in another function': [
      code => code.replace('def order', `def copy(number):\n    ${SQL}\n\ndef order`), sql({ line: 8, symbol: 'copy' })],
    'another weakness in the same function': [
      code => code.replace('def order(number):', 'def order(number):\n    query("DELETE FROM carts WHERE user = " + user)'),
      sql({ title: 'Deletes the cart of anyone', line: 8 })],
  }
  await each(t, cases, async (t, [change, found]) => {
    const before = copy(t, start)
    edit(before.repo, change)
    const run = await again(t, before, { found: [found] })
    const [now, known, ...others] = run.findings.findings
    assert.equal(others.length, 0)
    assert.equal(known.id, before.findings.findings[0].id)
    assert.notEqual(now.id, known.id)
    assert.deepEqual([now.known, now.related, known.related], [null, [known.id], [now.id]])
    // Seen a third time, each is recognised as itself, and the list does not grow.
    const third = await again(t, run, { found: [found] })
    assert.deepEqual(third.findings.findings.map(f => f.id), [now.id, known.id])
  })
})

test('several weaknesses on one line are followed without losing or adding any', async t => {
  const two = [sql({ title: 'Reads any order' }), sql({ title: 'Can delete tables' })]
  const before = await first(t, { found: two })
  const ids = Object.fromEntries(before.findings.findings.map(f => [f.title, f.id]))
  const swapped = byTitle(await again(t, before, { found: [sql({ title: 'Can delete all tables' })] }))
  assert.equal(swapped['Can delete all tables'].id, ids['Can delete tables'])
  assert.equal(swapped['Reads any order'].id, ids['Reads any order'])
  assert.equal(Object.keys(swapped).length, 2)
})

test('a finding that was refuted before is reported again, with the earlier reason next to it', async t => {
  const before = await first(t, { change: old, refuter: rules('refuted', 'The number is an integer by then.') })
  const run = await again(t, before, { found: [sql()] })
  const finding = only(run)
  assert.equal(run.calls.some(call => call.agent === 'known-finding-checker'), false)
  assert.equal(finding.id, before.findings.findings[0].id)
  assert.equal(finding.status, 'likely')
  assert.deepEqual([finding.known.recheck, finding.known.before.status, finding.known.before.reason], [null, 'refuted', 'The number is an integer by then.'])
  assert.equal(finding.first_seen, run.findings.created.slice(0, 10))
  assert.match(run.report, /^### SQL injection in order$/m)
  assert.match(section(run.report, 'Known findings'), /Refuted before.*now Likely.*\n  - Refuted before, because: The number is an integer by then\./)
})

test('a fixed finding that comes back has its ID and first day again', async t => {
  const before = await first(t, { change: old })
  edit(before.repo, code => code.replace(SQL, FIXED))
  const fixed = await again(t, before, { checker: rechecks({ 'SQL injection in order': { result: 'fixed', reason: 'Parameter.', file: 'app.py', line: 8, quoted_code: FIXED } }) })
  assert.equal(only(fixed).status, 'fixed')
  edit(before.repo, () => CODE)
  const run = await again(t, before, { found: [sql()] })
  assert.deepEqual([only(run).id, only(run).first_seen, only(run).status], [before.findings.findings[0].id, '2026-01-10', 'likely'])
  assert.match(section(run.report, 'Known findings'), /Fixed before.*reported again/)
})
