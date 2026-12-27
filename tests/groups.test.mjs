// Findings that one change fixes are shown together, and the report stays short without losing any.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { claims, finders, quadraticRegex, ratesByTitle, rules } from './answers.mjs'
import { assess, makeRepo, script } from './harness.mjs'

const files = { 'app.py': '# 1\n# 2\n# 3\n# 4\n# 5\n# 6\n# 7\n# 8\n# 9\n' }
const claim = (title, i) => ({
  ...quadraticRegex, title, file: 'app.py', line: i + 1, cwe: `CWE-${2000 + i}`, quoted_code: `# ${i + 1}`, cause: `Cause of ${title}.`,
  flow: { source: 'A visitor.', path: 'Through the page.', effect: 'It stops.' },
})
const run = (t, titles, rater, refuter = rules('likely')) => assess(t, { files, agents: {
  finder: finders({ 'ai-1': titles.map(claim) }), refuter, rater,
} })
const byTitle = ({ findings }) => Object.fromEntries(findings.findings.map(finding => [finding.title, finding]))
const section = (report, name) => report.split(`\n## ${name}\n`)[1].split('\n## ')[0]
const heads = report => [...report.matchAll(/^### (.*)$/gm)].map(match => match[1])

test('findings that one change fixes stand under the worst of them, each with its own ID, severity and status', async t => {
  const result = await run(t, ['No log', 'Shell', 'No limit', 'Alone'],
    ratesByTitle({ 'No log': 'low', Shell: 'critical', 'No limit': 'high', Alone: 'medium' }, { groups: [['No log', 'Shell', 'No limit']] }),
    ({ prompt }) => ({ verdicts: claims(prompt).map(({ ref, title }) => ({
      ref, defence: 'none', reason: 'Seen.', verdict: title === 'No limit' ? 'confirmed' : 'likely',
    })) }))
  const found = byTitle(result)
  assert.deepEqual(result.findings.groups, [{
    lead: found.Shell.id, others: [found['No limit'].id, found['No log'].id],
    reason: 'One change fixes No log and Shell and No limit.',
  }])
  // Grouping changes nothing about the findings themselves.
  assert.deepEqual(Object.values(found).map(f => [f.title, f.severity.level, f.status]), [
    ['No log', 'low', 'likely'], ['Shell', 'critical', 'likely'], ['No limit', 'high', 'confirmed'], ['Alone', 'medium', 'likely'],
  ])
  assert.ok(Object.values(found).every(f => f.cause === `Cause of ${f.title}.`))

  assert.deepEqual(heads(result.report), ['Shell', 'Alone'])
  const [, shell, alone] = result.report.split(/^### /m)
  assert.match(shell, /Fixed by the same change:\*\* One change fixes/)
  assert.ok(shell.includes(`  - \`${found['No limit'].id}\` High, Confirmed, fix by ${found['No limit'].fix_deadline}, \`app.py:3\`: No limit\n`))
  assert.ok(shell.includes(`  - \`${found['No log'].id}\` Low, Likely, fix by ${found['No log'].fix_deadline}, \`app.py:1\`: No log\n`))
  assert.match(alone, /Fixed by the same change:\*\* None/)
  assert.doesNotMatch(result.report, /Cause of No li|Cause of No log/)
  assert.match(result.report, /^- Open findings: 4, in 2 groups/m)
})

test('a grouping that cannot be right is not applied, loses nothing and is a gap', async t => {
  const levels = { A: 'high', B: 'high', C: 'high', D: 'low' }
  const cases = {
    'a finding in two groups': [['A', 'B'], ['B', 'C']],
    'an unknown finding': [['A', 'C99']],
    'a refuted finding': [['A', 'Wrong']],
  }
  for (const [name, groups] of Object.entries(cases)) {
    await t.test(name, async t => {
      const result = await run(t, ['A', 'B', 'C', 'D', 'Wrong'], request => {
        const answer = ratesByTitle(levels, { groups })(request)
        // The rater never sees a refuted finding, but it could guess its reference.
        for (const group of answer.groups) group.refs = group.refs.map(ref => ref === 'Wrong' ? 'C5' : ref)
        return answer
      }, ({ prompt }) => ({ verdicts: claims(prompt).map(({ ref, title }) => ({
        ref, defence: 'none', reason: 'Seen.', verdict: title === 'Wrong' ? 'refuted' : 'likely',
      })) }))
      assert.deepEqual(result.findings.groups, [])
      assert.deepEqual(heads(result.report), ['A', 'B', 'C'])
      assert.equal(byTitle(result).A.severity.level, 'high')
      assert.match(result.report, /Gap in phase Severity: .*not grouped/)
      for (const { id } of result.findings.findings) assert.ok(result.report.includes(id))
    })
  }
  await t.test('a valid group next to an invalid one is kept', async t => {
    const result = await run(t, ['A', 'B', 'C', 'D'], ratesByTitle(levels, { groups: [['A', 'B'], ['C', 'C99'], ['D']] }))
    assert.equal(result.findings.groups.length, 1)
    assert.deepEqual(heads(result.report), ['A', 'C'])
    assert.equal(result.findings.gaps.length, 1)
  })
})

test('a rater that fails leaves every finding on its own', async t => {
  const result = await run(t, ['A', 'B'], null)
  assert.deepEqual(result.findings.groups, [])
  assert.deepEqual(heads(result.report), ['A', 'B'])
  assert.match(result.report, /Gap in phase Severity: .*not grouped/)
})

test('an unrated finding does not disappear behind a low one', async t => {
  const result = await run(t, ['Low', 'Unrated'], ratesByTitle({ Low: 'low' }, { groups: [['Low', 'Unrated']] }))
  assert.deepEqual(heads(result.report), ['Unrated'])
})

test('hardening advice stands apart, unless the evidence or the severity says it is a weakness', async t => {
  const titles = ['Cookie flag', 'Proven', 'Severe', 'Unverified', 'Plain']
  const result = await run(t, titles,
    ratesByTitle({ 'Cookie flag': 'medium', Proven: 'medium', Severe: 'high', Unverified: 'medium', Plain: 'medium' },
      { hardening: titles.slice(0, 4) }),
    ({ prompt }) => ({ verdicts: claims(prompt).filter(({ title }) => title !== 'Unverified').map(({ ref, title }) => ({
      ref, defence: 'none', reason: 'Seen.', verdict: title === 'Proven' ? 'confirmed' : 'needs-manual-check',
    })) }))
  assert.deepEqual(result.findings.findings.filter(f => f.hardening).map(f => f.title), ['Cookie flag'])
  assert.deepEqual(heads(result.report).sort(), ['Plain', 'Proven', 'Severe', 'Unverified'])
  assert.match(section(result.report, 'Hardening advice'), /^- `F-\w+` Medium, Needs manual check, fix by \S+, `app\.py:1`: Cookie flag$/m)
})

test('a weakness leads a group, and hardening advice stands under it', async t => {
  const result = await run(t, ['Advice', 'Weakness'],
    ratesByTitle({ Advice: 'medium', Weakness: 'low' }, { hardening: ['Advice'], groups: [['Advice', 'Weakness']] }),
    rules('needs-manual-check'))
  assert.match(section(result.report, 'Low and info findings'),
    /^- `F-\w+` Low, .*: Weakness\n  - Not certain: .*\n  - `F-\w+` Medium, .*: Advice\n    - Not certain: .*$/m)
  assert.match(section(result.report, 'Hardening advice'), /None/)
})

test('many findings about few causes make a short report that names all of them', async t => {
  const long = text => `${text} `.repeat(12)
  const titles = Array.from({ length: 26 }, (_, i) => `Finding number ${i}`)
  const groups = Array.from({ length: 7 }, (_, g) => titles.filter((_, i) => i % 7 === g))
  const result = await assess(t, { files, agents: {
    finder: finders({ 'ai-1': titles.map((title, i) => ({
      ...claim(title, i), ...Object.fromEntries(['cause', 'scenario', 'evidence', 'fix', 'uncertainty', 'exploit_condition', 'verification']
        .map(field => [field, long('Words about it.')])),
    })) }),
    refuter: rules('confirmed', long('Seen in the code.')),
    rater: ratesByTitle(Object.fromEntries(titles.map(title => [title, 'high'])), { groups }),
  } })
  for (const { id } of result.findings.findings) assert.ok(result.report.includes(id))
  assert.equal(heads(result.report).length, 7)
  assert.match(result.report, /26, in 7 groups/)
  assert.ok(result.report.length < 20_000, `${result.report.length}`)
})

test('the report refuses a findings file whose groups would hide a finding', async t => {
  const result = await run(t, ['A', 'B'], ratesByTitle({ A: 'high', B: 'high' }))
  const [a, b] = result.findings.findings.map(f => f.id)
  const repo = makeRepo(t, { files: { 'findings.json': JSON.stringify({
    ...result.findings, groups: [{ lead: a, others: [b], reason: '' }, { lead: b, others: [a], reason: '' }],
  }) } })
  assert.throws(() => script('report.py', [`${repo}/findings.json`]), /groups/)
})
