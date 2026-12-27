// Which reports become one finding, and how findings are rated and ordered.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { claims, finders, quadraticRegex, rates, ratesByTitle, refs, reports, rules } from './answers.mjs'
import { assess } from './harness.mjs'

const files = { 'app.py': `import re
from fastapi import FastAPI
app = FastAPI()

@app.get("/orders/{number}")
def order(number: str, page: int):
    if re.search("(a+)+$", number): return None
    return db.query("SELECT * FROM orders WHERE number = '" + number + "'")
` }
const at = (line, cwe, title, more) => ({
  ...quadraticRegex, file: 'app.py', symbol: 'order', line, cwe, title, quoted_code: `line ${line}`, ...more,
})
const titles = run => run.findings.findings.map(finding => finding.title).sort()
const only = run => {
  assert.equal(run.findings.findings.length, 1)
  return run.findings.findings[0]
}

test('one weakness that several finders describe in their own way is one finding with all of its reports', async t => {
  const run = await assess(t, { files, agents: {
    finder: finders({
      'resource-exhaustion-1': [at(7, 'CWE-400', 'Slow regex', { confidence: 'low' })],
      'resource-exhaustion-2': [at(7, 'CWE-1333', 'Regex backtracks', { confidence: 'high', file: './app.py' })],
    }),
    refuter: rules('confirmed'),
  } })
  const finding = only(run)
  assert.equal(finding.title, 'Regex backtracks')
  assert.equal(finding.kind, 'resource-exhaustion')
  assert.deepEqual(finding.reported_by, ['resource-exhaustion-1', 'resource-exhaustion-2'])
  assert.deepEqual(finding.other_reports.map(other => [other.title, other.cwe]), [['Slow regex', 'CWE-400']])
})

test('an inventory item is the place, also when finders name different lines of the statement', async t => {
  const run = await assess(t, { files, agents: {
    finder: request => {
      const { id } = request.inventory.items.find(item => item.kind === 'regex')
      return finders({
        'resource-exhaustion-1': [at(7, 'CWE-1333', 'A', { item: id })],
        'resource-exhaustion-2': [at(8, 'CWE-1333', 'B', { item: id })],
      })(request)
    },
    refuter: rules('likely'),
  } })
  only(run)
})

test('weaknesses that may be distinct stay apart and are linked', async t => {
  const cases = {
    'another kind on the same line': [[at(5, 'CWE-862', 'No login')], [at(5, 'CWE-770', 'No page limit')]],
    'two reports of one finder': [[at(5, 'CWE-770', 'No page limit'), at(5, 'CWE-770', 'No rate limit')], []],
    'another line of the same function': [[at(7, 'CWE-89', 'First query')], [at(8, 'CWE-89', 'Second query')]],
    'no known kind': [[at(5, 'unknown', 'Odd')], [at(5, 'unknown', 'Strange')]],
  }
  for (const [name, [first, second]] of Object.entries(cases)) {
    await t.test(name, async t => {
      const run = await assess(t, { files, agents: {
        finder: finders({ 'injection-1': first, 'business-logic-1': second }), refuter: rules('likely'),
      } })
      const [a, b, ...others] = run.findings.findings
      assert.equal(others.length, 0)
      assert.notEqual(a.id, b.id)
      assert.deepEqual([a.related, b.related], [[b.id], [a.id]])
      assert.ok(run.report.includes(`Related findings:** \`${b.id}\``))
    })
  }
})

test('two weaknesses at one endpoint are not merged by the endpoint alone', async t => {
  const run = await assess(t, { files, agents: {
    finder: request => {
      const { id } = request.inventory.items.find(item => item.kind === 'endpoint')
      return finders({
        'authorization-1': [at(6, 'CWE-639', 'Reads orders of others', { item: id })],
        'authorization-2': [at(8, 'CWE-862', 'No check on the query', { item: id })],
      })(request)
    },
    refuter: rules('likely'),
  } })
  assert.equal(run.findings.findings.length, 2)
})

test('merged reports with different verdicts become separate findings again', async t => {
  const run = await assess(t, { files, agents: {
    finder: finders({
      'resource-exhaustion-1': [at(5, 'CWE-770', 'No page limit')],
      'resource-exhaustion-2': [at(5, 'CWE-770', 'No rate limit')],
    }),
    refuter: ({ prompt }) => ({ verdicts: claims(prompt).map(({ ref, title }) => ({
      ref, verdict: title === 'No page limit' ? 'refuted' : 'confirmed', defence: 'none', reason: 'Seen.',
    })) }),
  } })
  assert.deepEqual(run.findings.findings.map(f => [f.title, f.status]).sort(), [
    ['No page limit', 'refuted'], ['No rate limit', 'confirmed'],
  ])
  assert.match(run.report, /### No rate limit/)
  assert.match(run.report, /Related findings:\*\* `F-\w+` \(refuted\)/)
})

test('who reported a finding is recorded and changes nothing else', async t => {
  const single = at(8, 'CWE-89', 'Reported once')
  const double = at(7, 'CWE-1333', 'Reported twice')
  const run = await assess(t, { files, agents: {
    finder: finders({ 'injection-1': [single], 'resource-exhaustion-1': [double], 'resource-exhaustion-2': [double] }),
    refuter: rules('confirmed'),
  } })
  const { prompt } = run.calls.find(call => call.agent === 'refuter')
  assert.match(prompt, /Reported once/)
  assert.doesNotMatch(prompt, /reported_by|injection-1/)
  assert.deepEqual(run.findings.findings.map(f => [f.title, f.status, f.reported_by.length]).sort(), [
    ['Reported once', 'confirmed', 1], ['Reported twice', 'confirmed', 2],
  ])
})

test('the ID of a finding does not depend on who reports it, in what words, or what else is reported', async t => {
  const id = async (line, finder, code) => {
    const run = await assess(t, { files: { 'app.py': code }, agents: { finder: finders(finder(line)), refuter: rules('likely') } })
    return run.findings.findings.find(f => f.kind === 'resource-exhaustion').id
  }
  const before = await id(7, line => ({ 'resource-exhaustion-1': [at(line, 'CWE-1333', 'A')] }), files['app.py'])
  const after = await id(9, line => ({
    'injection-1': [at(line, 'CWE-89', 'Else')],
    'business-logic-1': [at(line, 'CWE-407', 'Other words', { symbol: '', quoted_code: 'x' })],
  }), `# new\n# lines\n${files['app.py'].replace('    if', '        if')}`)
  assert.equal(after, before)
})

test('many findings are refuted in batches by a limited number of refuters', async t => {
  const many = n => Array.from({ length: n }, (_, i) => at(i + 1, `CWE-${2000 + i}`, `Finding ${i}`))
  for (const [count, refuters] of [[1, 1], [20, 3], [200, 8]]) {
    const run = await assess(t, { files, agents: { finder: finders({ 'injection-1': many(count) }), refuter: rules('likely') } })
    assert.equal(run.calls.filter(call => call.agent === 'refuter').length, refuters)
    assert.ok(run.calls.length <= run.args.size.agents_at_most)
    assert.equal(run.findings.findings.filter(f => f.refutation.result === 'upheld').length, count)
  }
})

test('one rater rates every open finding, and the report starts with the worst', async t => {
  const levels = { Minor: 'low', Worst: 'critical', Bad: 'high', 'Bad and proven': 'high' }
  const names = [...Object.keys(levels), 'Wrong']
  const run = await assess(t, { files, agents: {
    finder: finders({ 'injection-1': names.map((name, i) => at(i + 1, `CWE-${2000 + i}`, name)) }),
    refuter: ({ prompt }) => ({ verdicts: claims(prompt).map(({ ref, title }) => ({
      ref, defence: 'none', reason: 'Seen.', verdict: { Wrong: 'refuted', 'Bad and proven': 'confirmed' }[title] ?? 'likely',
    })) }),
    rater: ratesByTitle(levels),
  } })
  assert.equal(run.calls.filter(call => call.agent === 'rater').length, 1)
  assert.deepEqual([...run.report.matchAll(/^### (.*)$/gm)].map(match => match[1]), ['Worst', 'Bad and proven', 'Bad'])
  assert.match(run.report, /^- `F-\w+` Low, Likely, fix by \S+, `app\.py:1`: Minor$/m)
  assert.match(run.report, /Critical 1, High 2, Medium 0, Low 1, Info 0$/m)
  const finding = title => run.findings.findings.find(f => f.title === title)
  assert.deepEqual(finding('Worst').severity, { level: 'critical', reason: 'Worst reason.' })
  assert.deepEqual([finding('Worst').status, finding('Worst').confidence], ['likely', 'high'])
  assert.equal(finding('Wrong').severity, null)
})

test('a rater that fails leaves findings unrated, and the report says so', async t => {
  const answers = {
    died: null,
    malformed: { ratings: [{ ref: 'C1', level: 'terrible', reason: '', hardening: false }], groups: [] },
    empty: { ratings: [], groups: [] },
    'contradicts itself': ({ prompt }) => ({ ratings: ['low', 'high'].map(level => ({ ref: refs(prompt)[0], level, reason: 'x', hardening: false })), groups: [] }),
  }
  for (const [name, rater] of Object.entries(answers)) {
    await t.test(name, async t => {
      const run = await assess(t, { files, agents: { finder: reports(at(7, 'CWE-1333', 'A')), refuter: rules('confirmed'), rater } })
      assert.equal(only(run).severity, null)
      assert.equal(only(run).status, 'confirmed')
      assert.match(run.report, /\*\*Severity:\*\* Not rated/)
      assert.match(run.report, /Not rated 1,/)
      assert.match(run.report, /Gap in phase Severity/)
    })
  }
})

test('the most cautious verdict counts when merged reports are both upheld', async t => {
  const run = await assess(t, { files, agents: {
    finder: finders({ 'resource-exhaustion-1': [at(7, 'CWE-1333', 'A')], 'resource-exhaustion-2': [at(7, 'CWE-1333', 'B')] }),
    refuter: ({ prompt }) => ({ verdicts: refs(prompt).map((ref, i) => ({ ref, verdict: ['confirmed', 'likely'][i], defence: 'none', reason: 'x' })) }),
    rater: rates('info'),
  } })
  assert.equal(only(run).status, 'likely')
  assert.deepEqual(titles(run), ['A'])
})
