import assert from 'node:assert/strict'
import { existsSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { quadraticRegex, refs, reports, rules } from './answers.mjs'
import { assess, makeRepo, readJson, script } from './harness.mjs'

const sample = 'quadratic-regex'

test('a reported weakness reaches refutation, the findings file and the report', async t => {
  const run = await assess(t, { sample, agents: {
    finder: reports(quadraticRegex),
    refuter: rules('confirmed', 'No length limit on the way to the regex.'),
  } })

  const refutation = run.calls.find(call => call.agent === 'refuter')
  assert.match(refutation.prompt, /Quadratic regex on the comment text/)

  assert.equal(run.findings.format, 'security-assessment/findings')
  assert.equal(run.findings.version, 1)
  const [finding, ...others] = run.findings.findings
  assert.equal(others.length, 0)
  assert.match(finding.id, /^F-[0-9a-f]{10}$/)
  assert.deepEqual(finding.location, { file: 'comments.py', line: 7, symbol: 'TRAILING_SPACE' })
  assert.equal(finding.status, 'confirmed')
  assert.deepEqual(finding.refutation, { result: 'upheld', reason: 'No length limit on the way to the regex.' })
  assert.deepEqual(finding.reported_by, ['resource-exhaustion-1'])
  assert.equal(finding.quoted_code, quadraticRegex.quoted_code)

  assert.ok(run.report.includes(finding.id))
  assert.ok(run.report.includes('`comments.py:7`'))
  assert.ok(run.report.includes(quadraticRegex.quoted_code))
  assert.ok(run.report.includes('findings.json'))
  assert.equal(existsSync(join(run.repo, 'ASSESSED_CODE_WAS_RUN')), false)
})

test('a finding without a verdict is unverified, not refuted', async t => {
  const second = { ...quadraticRegex, title: 'No limit on the slug', line: 9, symbol: 'SLUG' }
  const answers = {
    'one verdict is missing': ({ prompt }) => ({
      verdicts: [{ ref: refs(prompt)[0], verdict: 'confirmed', reason: 'Seen.' }],
    }),
    'verdicts contradict each other': ({ prompt }) => {
      const [first, last] = refs(prompt)
      return { verdicts: [
        { ref: first, verdict: 'confirmed', reason: 'Seen.' },
        { ref: last, verdict: 'refuted', reason: 'Limited.' },
        { ref: last, verdict: 'confirmed', reason: 'Seen.' },
      ] }
    },
  }
  for (const [name, refuter] of Object.entries(answers)) {
    await t.test(name, async t => {
      const run = await assess(t, { sample, agents: { finder: reports(quadraticRegex, second), refuter } })
      assert.deepEqual(run.findings.findings.map(f => [f.title, f.status, f.refutation.result]), [
        [quadraticRegex.title, 'confirmed', 'upheld'],
        [second.title, 'needs-manual-check', 'unverified'],
      ])
      assert.match(run.report, /No limit on the slug/)
    })
  }
})

test('a refuter that fails leaves its findings unverified and is reported as a gap', async t => {
  for (const [name, refuter] of Object.entries({
    died: null,
    'gave invalid output': { verdicts: 'none' },
  })) {
    await t.test(name, async t => {
      const run = await assess(t, { sample, agents: { finder: reports(quadraticRegex), refuter } })
      assert.equal(run.findings.findings[0].refutation.result, 'unverified')
      assert.equal(run.findings.gaps.length, 1)
      assert.match(run.report, /Quadratic regex on the comment text/)
    })
  }
})

test('a refuted finding stays in the findings file and is only counted in the report', async t => {
  const run = await assess(t, { sample, agents: {
    finder: reports(quadraticRegex), refuter: rules('refuted', 'The caller cuts the text.'),
  } })
  assert.equal(run.findings.findings[0].status, 'refuted')
  assert.doesNotMatch(run.report, /Quadratic regex on the comment text/)
  assert.match(run.report, /Refuted: 1/)
})

test('a finder that fails is a gap, not a clean result', async t => {
  const run = await assess(t, { sample, agents: { finder: null } })
  assert.deepEqual(run.findings.findings, [])
  assert.match(run.findings.gaps[0].detail, /resource-exhaustion-1/)
  assert.equal(run.findings.coverage.checked, 0)
  assert.match(run.report, /resource-exhaustion-1/)
})

test('records which inventory items were checked', async t => {
  const run = await assess(t, { sample, agents: {
    finder: ({ inventory }) => ({ checked: [inventory.items[0].id, 'regex-invented'], findings: [] }),
  } })
  const { items, checked, unchecked } = run.findings.coverage
  assert.deepEqual([items, checked], [2, 1])
  assert.deepEqual(unchecked.map(item => `${item.file}:${item.line}`), ['comments.py:9'])
  assert.match(run.report, /1 of 2/)
})

test('a finding keeps its ID when the code around it moves', async t => {
  const agents = shift => ({
    finder: ({ inventory }) => reports({
      ...quadraticRegex, item: inventory.items[0].id, line: quadraticRegex.line + shift,
    })({ inventory }),
    refuter: rules('likely'),
  })
  const code = 'import re\n\n\n\n\n\nTRAILING_SPACE = re.compile(r"\\s+$")\n'
  const before = await assess(t, { files: { 'comments.py': code }, agents: agents(0) })
  const after = await assess(t, { files: { 'comments.py': `# moved\n${code}` }, agents: agents(1) })
  assert.equal(after.findings.findings[0].location.line, 8)
  assert.equal(after.findings.findings[0].id, before.findings.findings[0].id)
})

test('never writes outside the assessed repo', t => {
  const outside = makeRepo(t, {})
  const repo = makeRepo(t, { sample })
  symlinkSync(outside, join(repo, 'docs'))
  assert.throws(() => script('assessment.py', ['prepare', repo]), /leads outside the repo/)
  assert.deepEqual(readdirSync(outside), [])
})

test('a result that lost findings on the way to the file is refused', async t => {
  const run = await assess(t, { sample, agents: { finder: reports(quadraticRegex), refuter: rules('likely') } })
  const path = join(run.runDir, 'workflow-result.json')
  writeFileSync(path, JSON.stringify({ ...readJson(path), findings: [] }))
  assert.throws(() => script('assessment.py', ['finish', run.runDir]), /holds 0 of 1 findings/)
})
