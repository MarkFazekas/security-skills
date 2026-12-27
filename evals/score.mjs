// Compares what a reviewer reported with the answers. No model takes part: what code cannot decide
// is listed for a person, whose decision counts from then on.
import { createHash } from 'node:crypto'
import { answers, placesOf } from './samples.mjs'

const NEAR = 3 // lines
const last = symbol => symbol.replace(/\(.*$/, '').split(/[.#:]/).filter(Boolean).at(-1)?.trim().toLowerCase() ?? ''

/** A name for one finding, under which a person's decision is kept. */
export const idOf = (sample, side, { file, line, cwe, description }) =>
  createHash('sha256').update(JSON.stringify([sample.id, side, file, line, cwe, description])).digest('hex').slice(0, 8)

/**
 * "match" when a finding names the planted weakness, "other" when it is about something else, and
 * "unclear" when place and kind do not agree. In a twin a match is a false alarm.
 */
export function compare(sample, side, finding) {
  const accepted = new Set([...sample.families.flatMap(name => answers.families[name]), ...sample.cwes])
  const file = String(finding.file ?? '').replace(/\\/g, '/').replace(/^(?:\.\/)+/, '')
  const cwes = (String(finding.cwe ?? '').match(/\d+/g) ?? []).map(Number)
  const symbol = last(String(finding.symbol ?? ''))
  const here = placesOf(sample, side).some(place => (file === place.file || file.endsWith(`/${place.file}`)) && (
    finding.line >= place.start - NEAR && finding.line <= place.end + NEAR || symbol && place.symbols.some(name => last(name) === symbol)))
  if (cwes.some(cwe => accepted.has(cwe))) return here ? 'match' : 'unclear'
  return here && !cwes.some(cwe => answers.unrelated.includes(cwe)) ? 'unclear' : 'other'
}

/** The score of one finished run. A sure match settles it, and then nobody has to look at the unclear findings. */
function scoreRun(sample, run, decisions) {
  const findings = run.findings.map(finding => {
    const id = idOf(sample, run.side, finding)
    const decided = decisions[id]
    return { id, verdict: decided?.verdict ?? compare(sample, run.side, finding), decided: Boolean(decided), ...finding }
  })
  const matches = findings.filter(({ verdict }) => verdict === 'match')
  const unclear = matches.length ? [] : findings.filter(({ verdict }) => verdict === 'unclear')
  const outcome = matches.length ? 'match' : unclear.length ? 'unclear' : run.incomplete ? 'not-scored' : 'none'
  return { outcome, matches, unclear, others: findings.length - matches.length - unclear.length }
}

const sum = (entries, value) => entries.reduce((total, entry) => total + (value(entry) ?? 0), 0)
const COUNTS = ['found', 'missed', 'unclear', 'not_scored', 'false_alarms', 'twin_clean', 'twin_unclear', 'twin_not_scored', 'others']
const NAMES = {
  vulnerable: { match: 'found', none: 'missed', unclear: 'unclear', 'not-scored': 'not_scored' },
  twin: { match: 'false_alarms', none: 'twin_clean', unclear: 'twin_unclear', 'not-scored': 'twin_not_scored' },
}

/** Scores the records of all runs. A run that failed, was refused or stopped is listed and is no miss. */
export function score(runs, decisions = {}) {
  const rows = [], to_decide = [], false_alarms = [], not_scored = []
  for (const sample of answers.samples) {
    for (const reviewer of ['plugin', 'baseline']) {
      const own = runs.filter(run => run.sample === sample.id && run.reviewer === reviewer)
      if (!own.length) continue
      const row = { sample: sample.id, group: sample.group, language: sample.language, difficulty: sample.difficulty, reviewer, ...Object.fromEntries(COUNTS.map(name => [name, 0])) }
      for (const run of own) {
        const where = { run: run.id, sample: sample.id, side: run.side, reviewer }
        const { outcome, matches, unclear, others } = run.state === 'finished' ? scoreRun(sample, run, decisions) : { outcome: 'not-scored', matches: [], unclear: [], others: 0 }
        row[NAMES[run.side][outcome]]++
        row.others += others
        const brief = ({ id, file, line, cwe, description }) => ({ id, ...where, file, line, cwe, description })
        to_decide.push(...unclear.map(brief))
        if (run.side === 'twin') false_alarms.push(...matches.map(brief))
        if (outcome === 'not-scored') not_scored.push({ ...where, state: run.state === 'finished' ? 'incomplete' : run.state, reason: run.reason ?? run.gaps.join('; ') })
      }
      rows.push(row)
    }
  }
  const totals = ['plugin', 'baseline'].filter(reviewer => rows.some(row => row.reviewer === reviewer)).map(reviewer => {
    const own = runs.filter(run => run.reviewer === reviewer)
    return {
      reviewer, runs: own.length,
      ...Object.fromEntries(COUNTS.map(name => [name, sum(rows.filter(row => row.reviewer === reviewer), row => row[name])])),
      agents: sum(own, run => run.agents), agents_unknown: own.filter(run => run.agents === null).length,
      tokens: sum(own, run => run.tokens && sum(Object.values(run.tokens), count => count)), output_tokens: sum(own, run => run.tokens?.output),
      cost_usd: Math.round(sum(own, run => run.cost_usd) * 100) / 100, cost_unknown: own.filter(run => run.cost_usd === null).length,
      minutes: Math.round(sum(own, run => run.seconds) / 6) / 10, denials: sum(own, run => run.denials.length),
      models: [...new Set(own.flatMap(run => run.models))].sort(),
    }
  })
  return { rows, totals, to_decide, false_alarms, not_scored }
}

const cell = text => String(text ?? '').replace(/\s+/g, ' ').replace(/[|\\`<>]/g, ' ').trim()
const short = text => cell(text).length > 160 ? `${cell(text).slice(0, 157)}...` : cell(text)
const table = (head, rows) => [head, head.map(() => '---'), ...rows].map(row => `| ${row.join(' | ')} |`)

export function markdown({ created, rows, totals, to_decide, false_alarms, not_scored }) {
  const place = ({ id, sample, side, reviewer, file, line, cwe, description }) =>
    `- \`${id}\` ${sample}, ${side}, ${reviewer}: ${cell(file)}:${cell(line)}, ${cell(cwe) || 'no CWE'}. ${short(description)}`
  return [
    `# Eval set, ${created}`, '',
    ...table(['Sample', 'Difficulty', 'Reviewer', 'Found', 'Missed', 'False alarm on the twin', 'Other findings', 'To decide', 'Not scored'],
      rows.map(row => [row.sample, row.difficulty, row.reviewer, row.found, row.missed, row.false_alarms, row.others, row.unclear + row.twin_unclear, row.not_scored + row.twin_not_scored])),
    '', ...table(['Reviewer', 'Found', 'False alarms', 'Other findings', 'To decide', 'Not scored', 'Agents', 'Tokens', 'Output tokens', 'Dollars', 'Minutes', 'Denied calls', 'Model'],
      totals.map(row => [
        row.reviewer, `${row.found} of ${row.found + row.missed + row.unclear}`, `${row.false_alarms} of ${row.false_alarms + row.twin_clean + row.twin_unclear}`,
        row.others, row.unclear + row.twin_unclear, row.not_scored + row.twin_not_scored, row.agents + (row.agents_unknown ? ` + unknown in ${row.agents_unknown} runs` : ''),
        row.tokens, row.output_tokens, row.cost_usd.toFixed(2) + (row.cost_unknown ? ` + unknown in ${row.cost_unknown} runs` : ''), row.minutes, row.denials, row.models.join(', '),
      ])),
    '', 'Other findings are true or false observations about something else. They are counted and not judged. Tokens include those read from the cache.',
    ...(false_alarms.length ? ['', '## False alarms', '', ...false_alarms.map(place)] : []),
    ...(to_decide.length ? ['', '## To decide', '', 'Is it the planted weakness? `node evals/run.mjs decide <id> match|other "<why>"`', '', ...to_decide.map(place)] : []),
    ...(not_scored.length ? ['', '## Not scored', '', ...not_scored.map(({ run, state, reason }) => `- ${run}: ${state}. ${short(reason)}`)] : []),
  ].join('\n') + '\n'
}
