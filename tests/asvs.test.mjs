// Verdicts on the requirements of the OWASP ASVS: what counts as one, and that no requirement gets lost.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { claims, rechecks, rules } from './answers.mjs'
import { assess, makeRepo, quickScript, readJson, ROOT } from './harness.mjs'
import { CODE, edit, first, SQL, sql } from './history.mjs'

const files = { 'app.py': CODE }
const evidence = [{ file: 'app.py', line: 8, quote: SQL }]
const row = (id, more) => ({ id, verdict: 'manual', reason: `Look up ${id} at the server.`, evidence: [], ...more })
const pass = { verdict: 'pass', reason: 'The one query is built here.', evidence }
const breaks = (requirements, more) => {
  const { item, evidence_basis, ...claim } = sql(more)
  return { ...claim, requirements }
}
/** A verifier. `rows` maps a requirement to what differs from "manual"; null leaves it out. */
const verifier = ({ rows = {}, absent = [], findings = [] } = {}) => ({ ids, sections }) => ({
  absent: absent.filter(entry => sections.some(({ id }) => id === entry.section)),
  rows: ids.filter(id => rows[id] !== null).map(id => row(id, rows[id])),
  findings: findings.filter(({ requirements }) => requirements.some(id => ids.includes(id))),
})
const checks = (results = {}) => ({ prompt }) => ({
  checks: claims(prompt).map(({ ref }) => ({ ref, result: 'holds', reason: 'Looked for an exception.', ...results[ref] })),
})
const judge = (t, answer, { level = '1', options = [], agents = {}, ...more } = {}) => assess(t, {
  files, mode: 'asvs', options: ['--asvs', level, ...options],
  agents: { 'asvs-verifier': typeof answer === 'function' ? answer : verifier(answer), refuter: rules('confirmed'), 'asvs-checker': checks(), ...agents }, ...more,
})
const matrix = run => Object.fromEntries(run.findings.asvs.requirements.map(entry => [entry.id, entry]))
const DATA = join(ROOT, 'skills/security-assessment/data/asvs')
const official = level => readJson(join(DATA, 'OWASP_Application_Security_Verification_Standard_5.0.0_en.json')).Requirements
  .flatMap(chapter => chapter.Items.flatMap(section => section.Items)).filter(({ L }) => Number(L) <= level)
/** A parser of its own, so that the test does not trust the writer. */
const cells = text => text.trimEnd().split('\r\n').map(line => [...line.matchAll(/"((?:[^"]|"")*)"(?:,|$)/g)].map(match => match[1].replaceAll('""', '"')))

test('the official data is unmodified and carries its attribution and license', () => {
  const data = readFileSync(join(DATA, 'OWASP_Application_Security_Verification_Standard_5.0.0_en.json'))
  const notice = readFileSync(join(DATA, 'NOTICE.md'), 'utf8')
  assert.ok(notice.includes(createHash('sha256').update(data).digest('hex')))
  for (const text of ['CC BY-SA 4.0', 'https://creativecommons.org/licenses/by-sa/4.0/', 'The OWASP Foundation', '5.0.0']) assert.ok(notice.includes(text), text)
})

test('every requirement of the level is a row, and levels include the lower ones', async t => {
  const expected = { 1: 70, 2: 253, 3: 345 }
  for (const [level, count] of Object.entries(expected)) {
    const run = await judge(t, {}, { level })
    const rows = run.findings.asvs.requirements
    assert.equal(rows.length, count)
    assert.deepEqual(rows.map(({ id, text }) => [id, text]), official(level).map(entry => [entry.Shortcode, entry.Description]))
    assert.equal(run.findings.mode, 'asvs')
    const { size } = run.args
    assert.equal(size.requirements, count)
    assert.ok(size.agents_at_least <= run.calls.length && run.calls.length <= size.agents_at_most)
    const verifiers = run.calls.filter(({ agent }) => agent === 'asvs-verifier')
    assert.equal(verifiers.length, size.verifiers)
    const csv = cells(readFileSync(join(run.runDir, 'asvs-matrix.csv'), 'utf8'))
    assert.deepEqual(csv.slice(1).map(([id]) => id), rows.map(({ id }) => id))
    assert.ok(csv.slice(1).every(line => line.at(-1).includes('CC BY-SA 4.0')))
  }
})

test('the level comes from the request, then from the profile, then it is 2', async t => {
  const look = async (repo, options) => {
    const { size } = JSON.parse(await quickScript('assessment.py', ['preflight', repo, '--output', makeRepo(t, {}), ...options]))
    return [size.asvs_level, size.asvs_level_from, size.requirements]
  }
  const plain = makeRepo(t, { files })
  const own = makeRepo(t, { files: { ...files, '.security/profile.json': '{"version": 1, "asvs_level": 1}' } })
  assert.deepEqual(await look(plain, ['--asvs']), [2, 'default', 253])
  assert.deepEqual(await look(own, ['--asvs']), [1, 'profile', 70])
  assert.deepEqual(await look(own, ['--asvs', '3']), [3, 'request', 345])
  await assert.rejects(look(plain, ['--asvs', '4']), /invalid choice/)
  await assert.rejects(look(plain, ['--asvs', '--probes']), /no scanners and no probes/)
  await assert.rejects(quickScript('assessment.py', ['prepare', plain, '--asvs', '1', '--approved-agents', '5']), /only 5 were approved/)
})

test('a failed requirement leads to its finding and back, and the report counts and does not claim compliance', async t => {
  const run = await judge(t, {
    rows: { 'V1.2.4': { verdict: 'fail', reason: 'The number is put into the query.' }, 'V2.2.1': { verdict: 'partial', reason: 'Only some input is checked.' }, 'V1.2.5': pass },
    findings: [breaks(['V1.2.4', 'V2.2.1', 'V77.1.1', 'the first one'])],
  })
  const [finding] = run.findings.findings
  const rows = matrix(run)
  assert.deepEqual([rows['V1.2.4'].verdict, rows['V1.2.4'].findings, rows['V2.2.1'].verdict, rows['V1.2.5'].verdict], ['fail', [finding.id], 'partial', 'pass'])
  assert.deepEqual(finding.asvs, ['V1.2.4', 'V2.2.1'])
  assert.deepEqual([finding.kind, finding.severity.level, finding.status], ['sql-injection', 'medium', 'confirmed'])
  assert.match(run.report, /^## ASVS 5\.0\.0, level 1$/m)
  assert.match(run.report, /\*\*Compliance with level 1 is not shown: 69 of 70 requirements are outstanding\*\* \(1 fail, 1 partial, 67 manual\)/)
  assert.match(run.report, /^\| All \| 70 \| 1 \| 1 \| 1 \| 67 \| 0 \|$/m)
  assert.match(run.report, new RegExp(`^- V1\\.2\\.4 \\(level 1\\) Fail, \`${finding.id}\`: "Verify that data selection`, 'm'))
  assert.match(run.report, /^- \*\*ASVS requirements:\*\* V1\.2\.4, V2\.2\.1$/m)
  assert.match(run.report, /Requirement texts: OWASP Application Security Verification Standard 5\.0\.0.*CC BY-SA 4\.0/)
  // The same matrix gives the same report, also when the rows change.
  run.findings.asvs.requirements.find(({ id }) => id === 'V1.2.5').verdict = 'manual'
  const path = join(makeRepo(t, {}), 'f.json')
  writeFileSync(path, JSON.stringify(run.findings))
  assert.match(await quickScript('report.py', [path]), /70 of 70 requirements are outstanding/)
})

test('only when nothing is outstanding does the report say so, and still certifies nothing', async t => {
  const rows = Object.fromEntries(official(1).map(({ Shortcode }) => [Shortcode, pass]))
  const run = await judge(t, { rows })
  assert.match(run.report, /\*\*No requirement of level 1 is outstanding in this assessment\.\*\*.*no certification/)
  assert.doesNotMatch(run.report, /\bcompliant\b|is outstanding.*fail/i)
  assert.match(run.report, /tried to prove 18 pass verdicts wrong; 0 did not hold.*\n?.*52 of the 70 passes rest on one agent/)
})

test('a verdict without what it needs becomes manual and never a pass', async t => {
  const guess = 'This does not apply to the application.'
  const cases = {
    'V1.2.1': [{ ...pass, evidence: [] }, /pass, but it came without evidence/],
    'V1.2.2': [{ ...pass, evidence: [{ ...evidence[0], file: 'gone.py' }] }, /not in the code \(gone\.py is no file/],
    'V1.2.3': [{ ...pass, evidence: [{ ...evidence[0], quote: 'cursor.execute(sql, args)' }] }, /the quote is not in app\.py/],
    'V1.2.4': [{ ...pass, reason: ' ' }, /without a reason/],
    'V1.2.5': [{ verdict: 'fail', reason: 'It is broken.' }, /fail, but no finding describes.*It is broken\./],
    'V1.3.1': [{ verdict: 'not-applicable', reason: 'n/a' }, /nothing specific/],
    'V1.3.2': [{ verdict: 'not-applicable', reason: guess }, /same reason was given for 2 requirements/],
    'V1.5.1': [{ verdict: 'not-applicable', reason: `V1.5.1: ${guess}` }, /same reason was given for 2/],
    'V2.1.1': [null, /Not assessed: no agent gave a verdict/],
    'V2.2.1': [pass, /an open finding concerns it: F-/],
  }
  const run = await judge(t, { rows: Object.fromEntries(Object.entries(cases).map(([id, [answer]]) => [id, answer])), findings: [breaks(['V2.2.1'])] })
  for (const [id, [, reason]] of Object.entries(cases)) {
    assert.equal(matrix(run)[id].verdict, 'manual', id)
    assert.match(matrix(run)[id].reason, reason, id)
  }
  assert.match(run.report, /NOT ASSESSED, no agent gave a verdict: V2\.1\.1$/m)
  assert.match(run.report, /Gap in phase Requirements: 1 of 70 requirements were not assessed/)
  assert.equal(matrix(await judge(t, { rows: { 'V1.2.4': { ...pass, evidence: [{ ...evidence[0], line: 99 }] } } }))['V1.2.4'].evidence[0].line, 8)
})

test('a section drops out once with its reason, and only when it has a condition that is false', async t => {
  const none = 'No dependency offers WebSocket, and no route upgrades a connection.'
  const guess = 'It is not used in this application at all.'
  const absent = [['V4.4', none], ['V8.2', none.replace('WebSocket', 'roles')], ['V10.4', guess], ['V6.2', guess], ['V3.3', 'no']].map(([section, reason]) => ({ section, reason }))
  const inside = Object.fromEntries(official(1).filter(({ Shortcode }) => absent.some(({ section }) => Shortcode.startsWith(`${section}.`))).map(({ Shortcode }) => [Shortcode, null]))
  const run = await judge(t, { absent, rows: inside })
  const rows = matrix(run)
  assert.deepEqual(run.findings.asvs.absent.map(({ section, reason }) => [section, reason]), [['V4.4', none]])
  assert.equal(rows['V4.4.1'].verdict, 'not-applicable')
  assert.equal(readFileSync(join(run.runDir, 'findings.json'), 'utf8').split(none).length - 1 <= 2, true)
  assert.match(run.report, /^- Section V4\.4 WebSocket, 1 requirement: No dependency offers WebSocket/m)
  for (const [id, reason] of [['V8.2.1', /applies to every application/], ['V10.4.1', /other chapters/], ['V6.2.1', /other chapters/], ['V3.3.1', /specific reason/]]) {
    assert.equal(rows[id].verdict, 'manual', id)
    assert.match(rows[id].reason, reason, id)
  }
  const csv = cells(readFileSync(join(run.runDir, 'asvs-matrix.csv'), 'utf8'))
  assert.match(csv.find(([id]) => id === 'V4.4.1')[6], /No dependency offers WebSocket/)
})

test('refuted findings and passes that a second agent defeats leave a requirement open', async t => {
  const answer = {
    rows: { 'V1.2.4': { verdict: 'fail', reason: 'Broken.' }, 'V1.2.5': pass, 'V1.3.2': pass, 'V4.4.1': null },
    absent: [{ section: 'V4.4', reason: 'No dependency offers WebSocket at all.' }], findings: [breaks(['V1.2.4'])],
  }
  const found = { result: 'does-not-hold', reason: 'other.py:3 starts a shell.' }
  const run = await judge(t, answer, { agents: { refuter: rules('refuted', 'The number is an integer.'), 'asvs-checker': checks({ 'V1.2.5': found, 'V4.4': { result: 'unclear', reason: 'ws.py is generated.' } }) } })
  const rows = matrix(run)
  assert.match(rows['V1.2.4'].reason, /finding F-\w+ was refuted: The number is an integer/)
  assert.match(rows['V1.2.5'].reason, /a second agent disagreed: other\.py:3/)
  assert.match(rows['V4.4.1'].reason, /did not confirm that: ws\.py/)
  assert.deepEqual(['V1.2.4', 'V1.2.5', 'V4.4.1', 'V1.3.2'].map(id => rows[id].verdict), ['manual', 'manual', 'manual', 'pass'])
  assert.match(run.report, /tried to prove 2 pass verdicts wrong; 1 did not hold/)
  // Without the second check a pass stands, and the report says that nobody looked again.
  const alone = await judge(t, answer, { agents: { 'asvs-checker': null } })
  assert.equal(matrix(alone)['V1.2.5'].verdict, 'pass')
  assert.match(alone.report, /2 of the 2 passes rest on one agent/)
  assert.match(alone.report, /Gap in phase Second check: second-check-1 stopped/)
  // Nobody could settle the finding, so the requirement is not failed either.
  const unsettled = await judge(t, answer, { agents: { refuter: null } })
  assert.equal(matrix(unsettled)['V1.2.4'].verdict, 'manual')
  assert.equal(matrix(unsettled)['V1.2.4'].findings.length, 1)
})

test('what a failed verifier leaves gets one more try, and then it is listed', async t => {
  const answer = verifier()
  const run = await judge(t, context => context.label === 'verifier-2' ? null : answer(context))
  const again = run.calls.filter(({ label }) => label.startsWith('verifier-again'))
  assert.equal(again.length, 1)
  assert.ok(run.findings.asvs.requirements.every(({ reason }) => !reason.startsWith('Not assessed')))
  for (const broken of [null, 'All fine.', { rows: 'none' }]) {
    const none = await judge(t, () => broken)
    assert.equal(none.findings.asvs.requirements.length, 70)
    assert.ok(none.findings.asvs.requirements.every(({ verdict }) => verdict === 'manual'))
    assert.match(none.report, /70 of 70 requirements are outstanding/)
    assert.ok(none.calls.length <= none.args.size.agents_at_most)
  }
})

test('verdicts on requirements outside the share, or twice with different results, change nothing for the better', async t => {
  const answer = verifier({ rows: { 'V1.2.5': pass } })
  const run = await judge(t, context => {
    const own = answer(context)
    return { ...own, rows: [...own.rows, row('V99.1.1', pass), row(context.ids.includes('V6.2.1') ? 'V1.2.4' : 'V6.2.1', pass), ...(context.ids.includes('V1.2.5') ? [row('V1.2.5')] : [])] }
  })
  const rows = matrix(run)
  assert.deepEqual(['V1.2.4', 'V6.2.1', 'V1.2.5'].map(id => rows[id].verdict), ['manual', 'manual', 'manual'])
  assert.match(rows['V1.2.5'].reason, /contradict/)
  assert.equal(rows['V99.1.1'], undefined)
})

test('known findings of a deep-dive keep their ID, are rechecked, and keep a requirement from passing', async t => {
  const before = await first(t)
  const [{ id }] = before.findings.findings
  const broken = { rows: { 'V1.2.4': { verdict: 'fail', reason: 'Broken.' } }, findings: [breaks(['V1.2.4'])] }
  const run = await judge(t, broken, { repo: before.repo })
  assert.deepEqual(run.findings.findings.map(finding => finding.id), [id])
  assert.equal(run.findings.findings[0].known.recheck.result, 'open')
  assert.ok(run.calls.filter(({ agent }) => agent === 'asvs-verifier').every(({ prompt }) => !prompt.includes(id) && !/\/known\b/.test(prompt)))
  // The next run misses it and calls the requirement met.
  const later = await judge(t, { rows: { 'V1.2.4': pass } }, { repo: before.repo })
  assert.equal(matrix(later)['V1.2.4'].verdict, 'manual')
  assert.deepEqual(matrix(later)['V1.2.4'].findings, [id])
  edit(before.repo, code => code.replace(SQL, 'return query("SELECT %s", number)'))
  const quote = 'return query("SELECT %s", number)'
  const fixed = await judge(t, { rows: { 'V1.2.4': { ...pass, evidence: [{ file: 'app.py', line: 8, quote }] } } }, { repo: before.repo,
    agents: { 'known-finding-checker': rechecks({ 'SQL injection in order': { result: 'fixed', file: 'app.py', line: 8, quoted_code: quote } }) } })
  assert.equal(matrix(fixed)['V1.2.4'].verdict, 'pass')
  assert.equal(readdirSync(join(before.repo, 'docs/security')).filter(name => name.endsWith('-asvs') || /-asvs-\d+$/.test(name)).length, 3)
})

test('text from agents and the repo stays data in the table, and secrets stay out', async t => {
  const secret = ['ghp', '_', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('')
  const run = await judge(t, { rows: {
    'V1.2.4': { reason: '=HYPERLINK("https://example.invalid";"x")' }, 'V1.2.5': { reason: ` \t@SUM(1)\n"quoted", ${secret}` }, 'V1.3.1': { reason: '-1+1 | <b>x</b>' },
  } })
  const csv = readFileSync(join(run.runDir, 'asvs-matrix.csv'), 'utf8')
  const lines = cells(csv)
  assert.equal(lines.length, 71)
  assert.ok(lines.every(line => line.length === lines[0].length && line.every(cell => !/^\s*[=+\-@]/.test(cell))))
  assert.equal(lines.find(([id]) => id === 'V1.2.4')[6], `'=HYPERLINK("https://example.invalid";"x")`)
  for (const text of [csv, run.report, JSON.stringify(run.findings)]) assert.ok(!text.includes(secret))
  assert.doesNotMatch(run.report, /(?<!\\)<b>/)
  assert.ok(existsSync(join(run.runDir, 'findings.json')))
})
