export const meta = {
  name: 'deep-dive',
  description: 'Search a whole application for weaknesses and try to refute each one. Started by the security-assessment skill',
  phases: [
    { title: 'Find', detail: 'one finder per perspective' },
    { title: 'Refute', detail: 'separate agents try to prove the findings wrong' },
  ],
}

// Arguments and result are described in docs/formats.md.

const AGENTS = 'security-skills'
const REFUTATION_BATCH = 8

// One entry per perspective. The key is also the name of its reference file and the
// perspective that the inventory assigns to items.
const PERSPECTIVES = {
  'resource-exhaustion': {
    finders: 1,
    task: 'input that makes the application spend unbounded time, memory, storage or money: regexes that backtrack, missing limits, amplification',
  },
}

const text = description => ({ type: 'string', description })
const object = properties => ({
  type: 'object', additionalProperties: false, required: Object.keys(properties), properties,
})

const FINDER_ANSWER = object({
  checked: { type: 'array', items: { type: 'string' }, description: 'IDs of the inventory items you checked in the code' },
  findings: {
    type: 'array',
    items: object({
      title: text('The weakness in one line'),
      cwe: text('For example CWE-1333'),
      item: text('ID of the inventory item it concerns, or empty'),
      file: text('Path from the root of the repo'),
      line: { type: 'integer' },
      symbol: text('Function, method, class or variable that holds the line, or empty'),
      quoted_code: text('The one to ten lines that show the weakness, copied exactly; secret values replaced by [redacted]'),
      cause: text('Why the code is weak'),
      exploit_condition: text('What must be true, and what access an attacker needs'),
      scenario: text('Concrete attack: who sends what, and what happens'),
      evidence: text('What in the code supports this, with file and line'),
      evidence_basis: { type: 'string', enum: ['read', 'measured'] },
      confidence: { type: 'string', enum: ['high', 'medium', 'low'] },
      fix: text('Concrete change that removes the cause'),
      verification: text('How to verify the fix, such as a regression test'),
      uncertainty: text('What you could not establish, or empty'),
    }),
  },
})

const REFUTER_ANSWER = object({
  verdicts: {
    type: 'array',
    items: object({
      ref: text('Reference of the finding'),
      verdict: { type: 'string', enum: ['confirmed', 'likely', 'needs-manual-check', 'refuted'] },
      reason: text('The deciding fact in the code, with file and line'),
    }),
  },
})

const input = typeof args === 'string' ? JSON.parse(args) : args
if (input?.version !== 2 || !input.repo || !input.shares) {
  throw new Error('deep-dive needs the arguments that "assessment.py prepare" prints. Start it with /security-assessment.')
}

const gaps = []

// Runs one agent. An agent that fails or is stopped gives null and a gap, never an exception.
async function ask(name, label, phase, prompt, schema) {
  let problem = 'stopped without an answer'
  try {
    const answer = await agent(prompt, { agentType: `${AGENTS}:${name}`, label, phase, schema })
    if (answer) return answer
  } catch (error) {
    problem = `failed: ${error.message}`
  }
  gaps.push({ phase, detail: `${label} ${problem}` })
  return null
}

// JSON keeps the text in one place, and without "<" it cannot close the tag.
const asData = value =>
  `<data-from-assessed-repo>\n${JSON.stringify(value, null, 2).replace(/</g, '\\u003c')}\n</data-from-assessed-repo>`

function finderPrompt(perspective, items) {
  return `Search the repo at ${input.repo} for this kind of weakness: ${PERSPECTIVES[perspective].task}.

First read the guidance for your perspective: ${input.references_dir}/perspectives/${perspective}.md
${items ? `Your share of the inventory is ${input.run_dir}/shares/${perspective}.json (${items} items, one per line). Read all of it, in parts when it is long. Check each item in the code, then search for weaknesses the inventory does not list.` : 'The inventory lists no items for your perspective. Search for weaknesses it does not list.'}
The search is independent of earlier assessments: apart from that share, leave ${input.repo}/docs/security unread.`
}

function refuterPrompt(batch) {
  return `Try to refute each of these ${batch.length} findings about the repo at ${input.repo}. Give one verdict per "ref".

${asData(batch.map(({ ref, claim }) => ({ ref, ...claim })))}`
}

phase('Find')
for (const [perspective, items] of Object.entries(input.shares)) {
  if (!PERSPECTIVES[perspective]) gaps.push({ phase: 'Find', detail: `no finder for perspective ${perspective}, ${items} items unchecked` })
}
const finders = Object.entries(PERSPECTIVES).flatMap(([perspective, { finders }]) =>
  Array.from({ length: finders }, (_, i) => ({ id: `${perspective}-${i + 1}`, perspective })))

// Every finding is needed before refutation, because it is refuted in batches.
const searches = await parallel(finders.map(finder => async () => {
  const items = input.shares[finder.perspective] ?? 0
  const answer = await ask('finder', finder.id, 'Find', finderPrompt(finder.perspective, items), FINDER_ANSWER)
  return { ...finder, completed: answer !== null, checked: answer?.checked ?? [], claims: answer?.findings ?? [] }
}))

const candidates = searches
  .flatMap(search => search.claims.map(claim => ({ claim, reported_by: [search.id] })))
  .map((candidate, i) => ({ ref: `C${i + 1}`, ...candidate }))
log(`${candidates.length} findings go to refutation`)

phase('Refute')
const batches = []
for (let i = 0; i < candidates.length; i += REFUTATION_BATCH) batches.push(candidates.slice(i, i + REFUTATION_BATCH))
const verdicts = (await parallel(batches.map((batch, i) => async () => {
  const answer = await ask('refuter', `refuter-${i + 1}`, 'Refute', refuterPrompt(batch), REFUTER_ANSWER)
  const asked = new Set(batch.map(candidate => candidate.ref))
  return (answer?.verdicts ?? []).filter(verdict => asked.has(verdict.ref))
}))).flat()

// Only an explicit verdict refutes a finding. None, or contradicting ones, leave it unverified.
function judge(ref) {
  const own = verdicts.filter(verdict => verdict.ref === ref)
  if (new Set(own.map(verdict => verdict.verdict)).size !== 1) {
    return {
      status: 'needs-manual-check',
      refutation: { result: 'unverified', reason: own.length ? 'The verdicts contradict each other.' : 'No verdict was given.' },
    }
  }
  const [{ verdict, reason }] = own
  const result = { refuted: 'refuted', 'needs-manual-check': 'inconclusive' }[verdict] ?? 'upheld'
  return { status: verdict, refutation: { result, reason } }
}

return {
  version: 1,
  mode: 'deep-dive',
  repo: input.repo,
  finders: searches.map(({ id, perspective, completed, checked }) => ({ id, perspective, completed, checked })),
  finding_count: candidates.length,
  findings: candidates.map(({ ref, claim, reported_by }) => ({ ...claim, reported_by, ...judge(ref) })),
  gaps,
}
