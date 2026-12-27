// Every open known finding gets a result, and none is closed without proof in the code.
import assert from 'node:assert/strict'
import { rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { ratesByTitle, rechecks, rules } from './answers.mjs'
import { SQL, FIXED, claim, sql, byTitle, section, only, edit, first, again, old, copy, each } from './history.mjs'

test('every open known finding gets a result, and those the search did not find stay in the report', async t => {
  const titles = ['Open', 'Changed', 'Fixed', 'Unclear', 'No answer']
  const before = await first(t, {
    found: titles.map((title, i) => claim(title, i + 1, { cwe: `CWE-${2000 + i}`, quoted_code: `old ${i}` })),
    change: old, rater: ratesByTitle(Object.fromEntries(titles.map(title => [title, 'high']))),
  })
  edit(before.repo, code => code.replace(SQL, FIXED))
  const run = await again(t, before, { checker: rechecks({
    Open: { file: 'app.py', line: 1, quoted_code: 'import re' },
    Changed: { result: 'changed', reason: 'Only one caller was corrected.', file: 'app.py', line: 7, symbol: 'order', quoted_code: 'def order(number):' },
    Fixed: { result: 'fixed', reason: 'The query has a parameter now.', file: 'app.py', line: 8, symbol: 'order', quoted_code: FIXED },
    Unclear: { result: 'not-checked', reason: 'It depends on the proxy.' },
    'No answer': null,
  }) })
  const found = byTitle(run)
  assert.deepEqual(titles.map(title => found[title].known.recheck.result), ['open', 'changed', 'fixed', 'not-checked', 'not-checked'])
  assert.deepEqual(titles.map(title => found[title].status), ['likely', 'likely', 'fixed', 'likely', 'likely'])
  assert.deepEqual(titles.map(title => found[title].fix_deadline), ['2026-02-09', '2026-02-09', null, '2026-02-09', '2026-02-09'])
  assert.deepEqual(titles.map(title => found[title].id), before.findings.findings.map(f => f.id))
  assert.deepEqual(found.Changed.location, { file: 'app.py', line: 7, symbol: 'order' })
  assert.deepEqual(found.Fixed.known.recheck.proof, { file: 'app.py', line: 8, quote: FIXED })

  for (const title of ['Open', 'Changed', 'Unclear', 'No answer']) assert.match(run.report, new RegExp(`^### ${title}$`, 'm'))
  assert.doesNotMatch(run.report, /^### Fixed$/m)
  const shown = section(run.report, 'Known findings')
  assert.match(shown, /Still open, not found again.*: Open\n/)
  assert.match(shown, /Changed, not found again.*: Changed\n  - Recheck: Only one caller was corrected\./)
  assert.match(shown, /Fixed, not found again.*: Fixed\n  - Recheck: The query has a parameter now\.\n  - Proof in the code, `app\.py:8`/)
  assert.match(shown, /Could not be checked, not found again.*: Unclear\n  - Recheck: It depends on the proxy\./)
  assert.match(run.report, /^- Open findings of earlier assessments: 5, now still open 1, changed 1, could not be checked 2, fixed 1; the search found 0 of them again$/m)
  assert.match(run.report, /^- Open findings: 4, /m)
  assert.match(run.report, /Gap in phase Known findings: 2 of 5/)

  // A fixed finding is not open any more; the others go on.
  const next = await again(t, run)
  assert.deepEqual(Object.keys(byTitle(next)).sort(), ['Changed', 'No answer', 'Open', 'Unclear'])
})

test('a fix counts only with code that shows it', { concurrency: 6 }, async t => {
  const start = await first(t)
  const fixed = { result: 'fixed', reason: 'It is gone.', file: 'app.py', line: 8, quoted_code: FIXED }
  const cases = {
    'the quote is not in the file': [{ ...fixed, quoted_code: 'return safe_query(number)' }, /not in app\.py/],
    'the quote is the weak code itself': [{ ...fixed, quoted_code: SQL }, /weak code itself/, code => code],
    'no quote': [{ ...fixed, quoted_code: '' }, /too short/],
    'no reason': [{ ...fixed, reason: ' ' }, /no reason/],
    'the file is gone': [{ ...fixed, quoted_code: SQL }, /not in app\.py/, null],
    'the file is gone, and it is called open': [{ result: 'open' }, /app\.py no longer exists/, null],
    'a file outside the repo': [{ ...fixed, file: '/etc/passwd', quoted_code: 'root:x:0:0:root' }, /not in \[outside the repo\]/],
  }
  await each(t, cases, async (t, [answer, reason, change = code => code.replace(SQL, FIXED)]) => {
    const before = copy(t, start)
    if (change) edit(before.repo, change)
    else rmSync(join(before.repo, 'app.py'))
    const run = await again(t, before, { checker: rechecks({ 'SQL injection in order': answer }) })
    const finding = only(run)
    assert.equal(finding.known.recheck.result, 'not-checked')
    assert.match(finding.known.recheck.reason, reason)
    assert.equal(finding.status, 'likely')
    assert.match(run.report, /^### SQL injection in order$/m)
  })
  await t.test('contradicting answers', async t => {
    const before = copy(t, start)
    edit(before.repo, code => code.replace(SQL, FIXED))
    const checker = request => ({ results: [{}, fixed].flatMap(answer => rechecks({ 'SQL injection in order': answer })(request).results) })
    assert.match(only(await again(t, before, { checker })).known.recheck.reason, /contradict/)
  })
})

test('a checker that fails closes nothing and is a gap', async t => {
  const before = await first(t)
  for (const checker of [null, { results: 'none' }, { results: [{ id: 'F-0123456789', result: 'fixed', reason: 'x', file: '', line: 0, symbol: '', quoted_code: '' }] }]) {
    const run = await again(t, before, { checker })
    assert.deepEqual([only(run).status, only(run).known.recheck.result], ['likely', 'not-checked'])
    assert.match(run.report, /Gap in phase Known findings/)
  }
})

test('search and recheck have to agree before a known finding is closed', { concurrency: 6 }, async t => {
  const start = await first(t, { rater: ratesByTitle({ 'SQL injection in order': 'high' }) })
  const fixed = rechecks({ 'SQL injection in order': { result: 'fixed', reason: 'A check stops it.', file: 'app.py', line: 7, quoted_code: 'def order(number):' } })
  const cases = {
    'found again, but called fixed': [{ checker: fixed }, 'likely', 'open'],
    'found again, no answer': [{ checker: null }, 'likely', 'open'],
    'refuted, but still open': [{ refuter: rules('refuted', 'A check stops it.') }, 'needs-manual-check', 'open'],
    'refuted, no answer': [{ refuter: rules('refuted'), checker: null }, 'needs-manual-check', 'not-checked'],
    'refuted and fixed': [{ refuter: rules('refuted'), checker: fixed }, 'fixed', 'fixed'],
  }
  await each(t, cases, async (t, [agents, status, result]) => {
    const before = copy(t, start)
    const run = await again(t, before, { found: [sql()], rater: ratesByTitle({ 'SQL injection in order': 'high' }), ...agents })
    const finding = only(run)
    assert.deepEqual([finding.id, finding.status, finding.known.recheck.result], [before.findings.findings[0].id, status, result])
    if (status !== 'fixed') assert.equal(finding.severity.level, 'high')
    assert.equal(/^### SQL injection in order$/m.test(run.report), status !== 'fixed')
  })
})

test('many known findings are divided between a few checkers, and what does not fit is named', async t => {
  const template = (await first(t)).findings.findings[0]
  const before = await first(t, { found: [] })
  writeFileSync(join(before.runDir, 'findings.json'), JSON.stringify({ ...before.findings, findings: Array.from({ length: 130 }, (_, i) => ({
    ...template, id: `F-${String(i).padStart(10, '0')}`, title: `Finding ${i}`, severity: { level: i < 125 ? 'high' : 'low', reason: 'x' },
  })) }))
  const run = await again(t, before)
  assert.equal(run.calls.filter(call => call.agent === 'known-finding-checker').length, 4)
  assert.equal(run.args.size.known_findings, 130)
  assert.ok(run.calls.length >= run.args.size.agents_at_least && run.calls.length <= run.args.size.agents_at_most)
  const left = run.findings.findings.filter(f => f.known.recheck.result === 'not-checked')
  assert.equal(run.findings.findings.length, 130)
  assert.equal(left.length, 10)
  assert.equal(left.filter(f => f.severity.level === 'low').length, 5)
  assert.match(run.report, /Gap in phase Known findings: 10 of 130/)
})
