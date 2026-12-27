import assert from 'node:assert/strict'
import { existsSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { DEFAULTS, finders, quadraticRegex, refs, reports, rules } from './answers.mjs'
import { assess, makeRepo, readJson, script } from './harness.mjs'

const sample = 'quadratic-regex'

test('a reported weakness reaches refutation, the findings file and the report', async t => {
  const run = await assess(t, { sample, separate: true, agents: {
    finder: reports(quadraticRegex),
    refuter: rules('confirmed', 'No length limit on the way to the regex.'),
  } })

  const refutation = run.calls.find(call => call.agent === 'refuter')
  assert.match(refutation.prompt, /Quadratic regex on the comment text/)

  assert.equal(run.findings.format, 'security-assessment/findings')
  assert.equal(run.findings.version, 3)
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
      verdicts: [{ ref: refs(prompt)[0], verdict: 'confirmed', defence: 'none', reason: 'Seen.' }],
    }),
    'verdicts contradict each other': ({ prompt }) => {
      const [first, last] = refs(prompt)
      return { verdicts: [
        { ref: first, verdict: 'confirmed', defence: 'none', reason: 'Seen.' },
        { ref: last, verdict: 'refuted', defence: 'none', reason: 'Limited.' },
        { ref: last, verdict: 'confirmed', defence: 'none', reason: 'Seen.' },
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
      assert.equal(run.findings.gaps.filter(gap => gap.phase === 'Refute').length, 1)
      assert.match(run.report, /Quadratic regex on the comment text/)
    })
  }
})

test('a refuted finding stays complete in the findings file and is one line in the report', async t => {
  const run = await assess(t, { sample, agents: {
    finder: reports(quadraticRegex), refuter: rules('refuted', 'The caller cuts the text.'),
  } })
  assert.equal(run.findings.findings[0].status, 'refuted')
  assert.equal(run.findings.findings[0].cause, quadraticRegex.cause)
  assert.match(run.report, /^- `F-\w+` Refuted, `comments\.py:7`: Quadratic regex on the comment text$/m)
  assert.doesNotMatch(run.report, /^### /m)
  assert.match(run.report, /Refuted: 1/)
})

test('finders that all fail are gaps, not a clean result', async t => {
  const run = await assess(t, { sample, agents: { finder: null } })
  assert.deepEqual(run.findings.findings, [])
  assert.ok(run.findings.gaps.some(gap => gap.detail.startsWith('resource-exhaustion-1')))
  assert.equal(run.findings.coverage.checked, 0)
  assert.match(run.report, /resource-exhaustion-1/)
})

test('records which inventory items were checked', async t => {
  const run = await assess(t, { sample, agents: {
    finder: ({ label, share }) => ({ checked: label === 'resource-exhaustion-1' ? [share.items[0].id, 'regex-invented'] : [], findings: [] }),
  } })
  const { items, checks, checked, unchecked, by_perspective } = run.findings.coverage
  assert.deepEqual([items, checks, checked], [4, 4, 1])
  assert.deepEqual(unchecked.map(item => `${item.file}:${item.line}`), ['comments.py:9', 'json.py:4', 'startup_job.py:4'])
  assert.deepEqual(by_perspective['resource-exhaustion'].by_kind.regex, { items: 2, checked: 1 })
  assert.match(run.report, /1 of 4/)
  assert.match(run.report, /^- regex .*1 of 2: `comments\.py:9`$/m)
  assert.ok(run.findings.gaps.some(gap => /injection-1 checked none of its 2 items/.test(gap.detail)))
})

test('an endpoint is checked by several perspectives, and each one counts for itself', async t => {
  const run = await assess(t, { files: { 'app/main.py': '@app.get("/")\ndef index(): ...\n' }, agents: {
    // A finder can only vouch for its own perspective, whatever it claims.
    finder: ({ label, inventory }) => ({ checked: label === 'authorization-2' ? [inventory.items[0].id] : [], findings: [] }),
  } })
  const { coverage } = run.findings
  assert.deepEqual([coverage.items, coverage.checks, coverage.checked], [1, 4, 1])
  assert.deepEqual(coverage.unchecked.map(item => item.perspective), ['injection', 'resource-exhaustion', 'business-logic'])
  assert.match(run.report, /^- endpoint \(perspective business-logic\): 1 of 1: `app\/main\.py:1`$/m)
  assert.match(run.report, /^- secrets: no inventory items, searched freely, 1 finder$/m)
})

test('what the inventory did not read is in the report', async t => {
  const run = await assess(t, { files: {
    'broken.py': 'def (:\n', 'node_modules/x/index.js': 'eval(x)\n', 'logo.png': '',
  }, agents: { finder: reports() } })
  assert.match(run.report, /`broken\.py`/)
  assert.match(run.report, /`node_modules`/)
  assert.deepEqual(run.findings.coverage.other_files, { '.png': 1 })
})

test('ten finders search from seven perspectives, after the map and without seeing each other', async t => {
  const run = await assess(t, { sample, files: { 'prompts/system.md': 'Be kind.\n' }, agents: { finder: reports() } })
  const searches = run.calls.filter(call => call.agent === 'finder')
  assert.deepEqual(searches.map(call => call.label).sort(), [
    'ai-1', 'ai-2', 'authorization-1', 'authorization-2', 'business-logic-1', 'injection-1',
    'resource-exhaustion-1', 'resource-exhaustion-2', 'secrets-1', 'supply-chain-1',
  ])
  assert.equal(run.calls[0].agent, 'mapper')
  assert.deepEqual(run.findings.map.permissions, ['Anonymous visitors may post comments.'])
  // The second finder of a perspective works from the code alone and in another order.
  const [first, second] = ['resource-exhaustion-1', 'resource-exhaustion-2'].map(id => searches.find(call => call.label === id))
  assert.match(first.prompt, /Anonymous visitors may post comments/)
  assert.doesNotMatch(second.prompt, /Anonymous visitors may post comments/)
  const order = id => readJson(join(run.runDir, 'shares', `${id}.json`)).items.map(item => item.line)
  assert.deepEqual(order('resource-exhaustion-2'), order('resource-exhaustion-1').reverse())
  for (const { prompt } of searches) {
    const guidance = prompt.match(/\S+\/references\/perspectives\/[\w-]+\.md/)[0]
    assert.ok(existsSync(guidance), guidance)
  }
})

test('without a usable map every finder still searches its full share', async t => {
  const empty = { purpose: '', permissions: [], data_flows: [' '], trust_boundaries: [] }
  for (const [name, mapper] of Object.entries({
    died: null, empty, malformed: 'One finder is enough.', 'one part is empty': { ...empty, permissions: ['Admins may do all.'] },
  })) {
    await t.test(name, async t => {
      const run = await assess(t, { sample, agents: { mapper, finder: reports(quadraticRegex), refuter: rules('likely') } })
      assert.equal(run.calls.filter(call => call.agent === 'finder').length, 9)
      assert.equal(run.findings.coverage.checked, 4)
      assert.equal(run.findings.findings.length, 1)
      assert.ok(run.findings.gaps.some(gap => gap.phase === 'Map'))
      assert.match(run.report, /Gap in phase Map/)
    })
  }
})

test('a map that is too long is cut, and the report says so', async t => {
  const mapper = { ...DEFAULTS.mapper, data_flows: Array.from({ length: 5000 }, (_, i) => `Flow ${i}`) }
  const run = await assess(t, { sample, agents: { mapper, finder: reports() } })
  assert.ok(run.calls.every(call => call.prompt.length < 6000))
  assert.match(run.report, /Gap in phase Map: 4960 entries/)
})

test('a failed finder leaves the findings of the others, and its items unchecked', async t => {
  const broken = {
    'injection-1': null, 'secrets-1': { findings: 'none' }, 'ai-1': 'I refuse.',
    ...Object.fromEntries(['injection', 'secrets', 'ai'].flatMap(name => [1, 2].map(round => [`${name}-gap-${round}`, null]))),
  }
  const others = finders({ 'resource-exhaustion-2': [quadraticRegex] })
  const run = await assess(t, { sample, files: { 'prompts/system.md': 'Be kind.\n' }, agents: {
    finder: request => request.label in broken ? broken[request.label] : others(request), refuter: rules('likely'),
  } })
  assert.equal(run.findings.findings.length, 1)
  assert.deepEqual(run.findings.gaps.map(gap => gap.detail.split(' ')[0]).sort(), Object.keys(broken).sort())
  assert.deepEqual(run.findings.coverage.unchecked.map(item => item.perspective), ['injection', 'injection'])
  assert.match(run.report, /^- injection: NOT SEARCHED/m)
  assert.match(run.report, /^- ai: .*4 finders, 3 failed$/m)
})

const regexes = n => `import re\n${'re.compile("a+$")\n'.repeat(n)}`

test('a large share is divided between finders, and what the limit cuts is unchecked', async t => {
  const files = Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`pkg${i}/m.py`, regexes(100)]))
  // Every finder claims all items; only those in its share count.
  const finder = ({ inventory }) => ({ checked: inventory.items.map(item => item.id), findings: [] })
  const run = await assess(t, { files, agents: { finder } })
  assert.ok(JSON.stringify(run.args).length < 5000)
  assert.ok(run.calls.every(call => call.prompt.length < 5000))
  const { size } = run.args
  assert.equal(size.finders, 20)
  // The mapper, 20 finders and 6 gap finders; at most also 8 and 4 refuters and the rater.
  assert.deepEqual([size.agents_at_least, size.agents_at_most], [27, 40])
  assert.equal(run.calls.length, size.agents_at_least)
  const { coverage } = run.findings
  assert.deepEqual([coverage.items, coverage.unchecked.length, size.checks_not_assigned], [4000, 1150, 2050])
  assert.ok(coverage.unchecked.every(item => !item.assigned))
  const [line] = run.report.match(/^- regex .*$/m)
  assert.match(line, /1150 of 4000/)
  assert.match(line, /`pkg\d+` \d+.*and \d+ more/)
  assert.match(run.report, /given to no finder.*: 1150, of which 0 in test/)
  assert.ok(run.report.length < 6000)
})

test('test code comes last, adds no finder and is listed when there is no room for it', async t => {
  const run = await assess(t, { files: {
    'tests/test_a.py': regexes(400), 'app.py': regexes(200), 'web/form.spec.ts': 'eval(x)\n',
  }, agents: { finder: request => /-gap-/.test(request.label) ? null : reports()(request) } })
  assert.equal(run.args.size.finders, 11)
  const shares = readdirSync(join(run.runDir, 'shares')).filter(name => /^resource-exhaustion-\d/.test(name))
    .map(name => readJson(join(run.runDir, 'shares', name)).items)
  assert.equal(shares.length, 4)
  for (const items of shares) {
    assert.equal(items.length, 150)
    assert.equal(items.slice(0, 100).some(item => item.test_code), false)
    assert.equal(items.slice(100).every(item => item.test_code), true)
  }
  const { unchecked } = run.findings.coverage
  // 100 of 400 fit into the first round; the second goes the other way round and takes 100 others.
  assert.equal(unchecked.length, 200)
  assert.ok(unchecked.every(item => item.file === 'tests/test_a.py' && item.test_code))
  assert.match(run.report, /^- regex .*200 of 600, 200 in test or sample code/m)
})

test('a finder that is lost on the way to the file is a gap', async t => {
  const run = await assess(t, { sample, agents: { finder: reports() } })
  const result = readJson(run.resultFile).result
  writeFileSync(run.resultFile, JSON.stringify({ ...result, finders: result.finders.filter(f => f.id !== 'injection-1') }))
  script('assessment.py', ['finish', run.runDir, run.resultFile])
  const findings = readJson(join(run.runDir, 'findings.json'))
  assert.match(findings.gaps[0].detail, /injection-1/)
  assert.equal(findings.coverage.checked, 2)
})

test('a finding keeps its ID when the code moves and the CWE is another one of the same kind', async t => {
  const agents = (shift, cwe) => ({
    finder: reports({ ...quadraticRegex, line: quadraticRegex.line + shift, cwe }),
    refuter: rules('likely'),
  })
  const code = 'import re\n\n\n\n\n\nTRAILING_SPACE = re.compile(r"\\s+$")\n'
  const before = await assess(t, { files: { 'comments.py': code }, agents: agents(0, 'CWE-1333') })
  const after = await assess(t, { files: { 'comments.py': `# moved\n${code}` }, agents: agents(1, 'CWE-400: uncontrolled consumption') })
  assert.equal(after.findings.findings[0].location.line, 8)
  assert.equal(after.findings.findings[0].id, before.findings.findings[0].id)
})

test('never writes outside the assessed repo', t => {
  const outside = makeRepo(t, {})
  const repo = makeRepo(t, { sample })
  symlinkSync(outside, join(repo, 'docs'))
  assert.throws(() => script('assessment.py', ['prepare', repo, '--approved-agents', '99']), /leads outside the repo/)
  assert.deepEqual(readdirSync(outside), [])
})

test('a result that lost findings on the way to the file is refused', async t => {
  const run = await assess(t, { sample, agents: { finder: reports(quadraticRegex), refuter: rules('likely') } })
  const path = join(run.runDir, 'workflow-result.json')
  writeFileSync(path, JSON.stringify({ ...readJson(path), findings: [] }))
  assert.throws(() => script('assessment.py', ['finish', run.runDir]), /holds 0 of 1 findings/)
})
