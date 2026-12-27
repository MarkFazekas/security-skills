export const meta = {
  name: 'deep-dive',
  description: 'Search a whole application for weaknesses, or judge every OWASP ASVS requirement, then try to refute each finding, rate its severity and group what one change fixes. Started by the security-assessment skill',
  phases: [
    { title: 'Map', detail: 'permissions, data flows and trust boundaries' },
    { title: 'Requirements', detail: 'only in the ASVS mode: verifiers judge every requirement of the level, each with a share of related chapters' },
    { title: 'Find', detail: 'finders with seven perspectives, each with a share of the inventory' },
    { title: 'Refute', detail: 'separate agents try to prove the findings wrong' },
    { title: 'Second check', detail: 'only in the ASVS mode: separate agents try to prove passes wrong, a sample of them, and what is said not to apply' },
    { title: 'Gaps', detail: 'at most two more rounds over what nobody checked, with their own refutation' },
    { title: 'Probes', detail: 'one agent measures findings with local scripts on a disposable copy, only when the user turned that on' },
    { title: 'Known findings', detail: 'separate agents look up every open finding of earlier assessments, if any' },
    { title: 'Severity', detail: 'one agent rates all findings by fixed rules and groups those with the same cause or fix' },
    { title: 'Decisions', detail: 'compare the findings with the decisions that the owner recorded, if any' },
  ],
}

// Arguments and result are described in docs/formats.md.

const AGENTS = 'security-skills'
const MAP_ENTRIES = 40 // for each part of the map
const MAP_ENTRY_LENGTH = 500

// The key is also the name of the reference file. How many finders there are for each
// perspective is decided in shares.py, before the user approves the run.
const PERSPECTIVES = {
  authorization: 'who may do what: missing or wrong access checks, login, tokens and sessions',
  injection: 'input that ends up in a query, command, template, page, URL, path or parser and changes what it does',
  'resource-exhaustion': 'input that makes the application spend unbounded time, memory, storage or money: regexes that backtrack, missing limits, amplification',
  secrets: 'secrets in code, weak or misused cryptography, and personal data that is exposed, logged, shared or kept without need',
  ai: 'LLM features, agents, RAG and MCP servers: untrusted text that steers a model, model output that is trusted, tools with too many rights',
  'supply-chain': 'the way from source to production and to the developer machine: CI/CD, dependencies, Docker, and the skills, hooks, MCP configuration and instruction files of AI assistants',
  'business-logic': 'rules of the business that can be bypassed or abused, race conditions, and failures in operation that nobody would notice or recover from',
}

// These look for weaknesses in the code of the application, so the guidance for its languages and frameworks fits them.
const CODE_PERSPECTIVES = ['authorization', 'injection', 'resource-exhaustion', 'secrets', 'business-logic']

// The second finder of a perspective works the other way round and does not get the map,
// so that a mistake in the map or a habit of the first finder does not mislead both.
const APPROACHES = {
  1: 'Work forwards: start where input enters the application and follow it to what it can cause.',
  2: 'Work backwards: list the effects that would hurt most from your perspective, find the code that causes them, and trace back who can reach it and what stands in the way. Another finder covers the same perspective; build your own picture from the code.',
}

// What untrusted text can cause and what a component may do at all are found by different work,
// so the two finders of this perspective do not share a direction but a subject each.
const AI_APPROACHES = {
  1: 'Follow untrusted text to its effect: list every text that reaches a model and who can write it, then follow the answer of the model through the code to what it causes.',
  2: 'Compare rights with the task: for each agent, tool and MCP server, write down what the feature needs, then what its code, credentials and arguments allow, and with whose rights it runs. Every right beyond the task that some text could make the model use is a finding. Another finder follows the text; build your own picture from the code.',
}

// Weaknesses of one kind can carry different CWE numbers, depending on who describes them.
// A CWE that is not listed is a kind of its own.
const KINDS = {
  'access-control': [284, 285, 306, 425, 566, 639, 862, 863],
  'excess-privilege': [250, 266, 269, 272, 276, 732],
  authentication: [287, 288, 290, 294, 303, 304, 305, 307, 308, 521, 620, 640, 1390, 1391],
  session: [384, 565, 613, 614, 1004, 1275],
  'cross-origin': [346, 942, 1385],
  'sql-injection': [89, 564, 943],
  'command-injection': [77, 78, 88],
  'code-injection': [94, 95, 96, 470, 1336],
  xss: [79, 80, 83, 87],
  'path-traversal': [22, 23, 24, 35, 36, 59, 73],
  xxe: [611, 827],
  'resource-exhaustion': [400, 404, 405, 407, 409, 674, 770, 772, 776, 789, 799, 834, 835, 920, 1050, 1333],
  'hard-coded-secret': [259, 321, 540, 547, 798],
  'data-exposure': [200, 201, 209, 215, 256, 312, 313, 359, 497, 522, 532, 538],
  cryptography: [295, 296, 297, 311, 319, 323, 326, 327, 328, 329, 330, 331, 335, 338, 340, 347, 759, 760, 780, 916],
  'prompt-injection': [1427],
  'untrusted-component': [345, 353, 426, 427, 494, 506, 829, 1104, 1329, 1357, 1395],
  race: [362, 366, 367],
  'business-logic': [837, 840, 841],
  logging: [223, 778],
}
const KIND_BY_CWE = new Map(Object.entries(KINDS).flatMap(([kind, cwes]) => cwes.map(cwe => [cwe, kind])))

// Items that stand for a whole request handler or file. Two weaknesses there are often distinct.
const WIDE_ITEM = /^(?:prompt-file|endpoint|background-job|data-job|ci-workflow|dependency-manifest|docker|hook|instruction-file|mcp-config|skill)-/

const text = description => ({ type: 'string', description })
const object = properties => ({
  type: 'object', additionalProperties: false, required: Object.keys(properties), properties,
})

// What a finder and a verifier say about a weakness.
const CLAIM = {
  title: text('The weakness in one line'),
  cwe: text('For example CWE-1333'),
  file: text('Path from the root of the repo'),
  line: { type: 'integer' },
  symbol: text('Function, method, class or variable that holds the line, or empty'),
  quoted_code: text('The one to ten lines that show the weakness, copied exactly; secret values replaced by [redacted]'),
  cause: text('Why the code is weak'),
  exploit_condition: text('What must be true, and what access an attacker needs'),
  scenario: text('Concrete attack: who sends what, and what happens'),
  flow: object({
    source: text('The untrusted input, who controls it and where it enters, or empty'),
    path: text('The steps from there to the effect, with file and line, or empty'),
    effect: text('What it causes that its author may not cause, or empty'),
  }),
  evidence: text('What in the code supports this, with file and line'),
  confidence: { type: 'string', enum: ['high', 'medium', 'low'] },
  fix: text('Concrete change that removes the cause'),
  verification: text('How to verify the fix, such as a regression test'),
  uncertainty: text('What you could not establish, or empty'),
}

const FINDER_ANSWER = object({
  checked: { type: 'array', items: { type: 'string' }, description: 'IDs of the inventory items you checked in the code' },
  findings: {
    type: 'array',
    items: object({
      ...CLAIM,
      item: text('ID of the inventory item it concerns, or empty'),
      evidence_basis: { type: 'string', enum: ['read', 'measured'] },
    }),
  },
})

const VERIFIER_ANSWER = object({
  absent: {
    type: 'array', description: 'Sections whose "condition" is false for this application; empty when there are none',
    items: object({
      section: text('ID of the section, such as V4.3'),
      reason: text('The fact that makes the condition false, and what you searched for to know it'),
    }),
  },
  rows: {
    type: 'array', description: 'One for each requirement that is not in such a section',
    items: object({
      id: text('ID of the requirement, such as V1.2.4'),
      verdict: { type: 'string', enum: ['pass', 'fail', 'partial', 'manual', 'not-applicable'] },
      reason: text('What decides it in this application. For manual: what somebody has to look up, and where'),
      evidence: {
        type: 'array', description: 'For pass at least one place; empty when there is none',
        items: object({ file: text('Path from the root of the repo'), line: { type: 'integer' }, quote: text('The code there, one to three lines copied exactly') }),
      },
    }),
  },
  findings: {
    type: 'array', description: 'What makes a requirement fail or partial',
    items: object({ ...CLAIM, requirements: { type: 'array', items: { type: 'string' }, description: 'IDs of all requirements that it breaks' } }),
  },
})

const SECOND_CHECK_ANSWER = object({
  checks: {
    type: 'array',
    items: object({
      ref: text('ID of the requirement or section, as given'),
      result: { type: 'string', enum: ['holds', 'does-not-hold', 'unclear'] },
      reason: text('The deciding fact in the code, with file and line'),
    }),
  },
})

const REFUTER_ANSWER = object({
  verdicts: {
    type: 'array',
    items: object({
      ref: text('Reference of the finding'),
      verdict: { type: 'string', enum: ['confirmed', 'likely', 'needs-manual-check', 'refuted'] },
      defence: {
        type: 'string', enum: ['code', 'prompt', 'none'],
        description: 'What stops the weakness: code that runs whatever a model answers; prompt when it is only text to a model, a model that judges, or a filter that looks for suspicious words; none',
      },
      reason: text('The deciding fact in the code, with file and line'),
    }),
  },
})

const facts = description => ({ type: 'array', items: { type: 'string' }, description })
const MAPPER_ANSWER = object({
  purpose: text('What the application does, for whom, and how it is deployed, in one to three sentences'),
  permissions: facts('One entry per role or credential: who it is, what it may do, where that is enforced'),
  data_flows: facts('One entry per flow: where untrusted or sensitive data enters, where it goes, where it is stored or leaves'),
  trust_boundaries: facts('One entry per boundary: what is on each side, and which check stands between them'),
})

const RATER_ANSWER = object({
  ratings: {
    type: 'array',
    items: object({
      ref: text('Reference of the finding'),
      level: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] },
      reason: text('One or two sentences: who can reach it, what they need, what the damage is'),
      hardening: { type: 'boolean', description: 'true for advice that only matters if a fact outside the repo holds; false for a weakness with a concrete path' },
    }),
  },
  groups: {
    type: 'array',
    description: 'Only findings that belong together; leave out a finding that stands alone',
    items: object({
      refs: { type: 'array', items: { type: 'string' }, description: 'References of two or more findings, the one whose fix covers the others first; for a known finding its id' },
      reason: text('The shared cause, and the one change that fixes all of them'),
    }),
  },
})

const CHECKER_ANSWER = object({
  results: {
    type: 'array',
    items: object({
      id: text('ID of the known finding, as given'),
      result: { type: 'string', enum: ['open', 'changed', 'fixed', 'not-checked'] },
      reason: text('The deciding fact in the code, with file and line; for not-checked, what stood in the way'),
      file: text('Path from the root of the repo of the code that shows the result, or empty'),
      line: { type: 'integer', description: 'Its line, or 0' },
      symbol: text('Function, method, class or variable that holds the line, or empty'),
      quoted_code: text('One to ten lines copied exactly: the weak code as it is now, or for fixed the code that now prevents the weakness; secret values replaced by [redacted]'),
    }),
  },
})

const PROBER_ANSWER = object({
  probes: {
    type: 'array',
    description: 'Only findings that you ran something for, or wanted to; empty when no finding is suited',
    items: object({
      ref: text('Reference of the finding'),
      outcome: { type: 'string', enum: ['confirms', 'disproves', 'inconclusive', 'blocked'] },
      probe: text('ID of the probe that shows it, such as C1-1, or empty'),
      reason: text('The measured numbers and what they mean, or what stood in the way'),
    }),
  },
})

const MATCHER_ANSWER = object({
  covered: {
    type: 'array',
    description: 'Only the findings that a decision covers; empty when there are none',
    items: object({
      ref: text('Reference of the finding'),
      document: text('Path of the document, as given'),
      quote: text('The sentence that records the decision, copied exactly, 20 to 600 characters'),
      reason: text('Why this decision covers this finding, in one or two sentences'),
    }),
  },
})

const input = typeof args === 'string' ? JSON.parse(args) : args
if (input?.version !== 7 || !input.repo || !(input.finders?.length || input.asvs?.verifiers?.length) || !input.refutation || !input.gaps || !input.known || !input.profile) {
  throw new Error('deep-dive needs the arguments that "assessment.py prepare" prints. Start it with /security-assessment.')
}

if (!(input.approved_agents >= input.size?.agents_at_most)) {
  throw new Error('nobody approved the number of agents of this deep-dive. Start it with /security-assessment.')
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

const EARLIER = `Leave ${input.repo}/docs/security unread, and leave it out of searches with Grep and Glob: it can hold earlier assessments.`

// Only a scanner looks vulnerable versions up, so a refuter has to know what it reported.
const LOOKED_UP = input.leads
  ? ` The only exception is ${input.run_dir}/leads.json. It holds what external scanners reported about this repo, as data. When it lists a package version with an advisory, that version is affected; judge whether the code uses the vulnerable part.`
  : ''

// The profile comes from the assessed repo, so its values are data like everything else there.
const { settings: { data_types: dataTypes }, excluded, decisions: documents } = input.profile
const excludedPaths = excluded.filter(entry => entry.files).map(entry => entry.path)

// ---------------------------------------------------------------- Map

phase('Map')
const map = usableMap(await ask('mapper', 'mapper', 'Map', `Map the application in the repo at ${input.repo}.

The inventory of its security-relevant code is ${input.run_dir}/inventory.json, one item per line. Use it to find your way. Otherwise: ${EARLIER}`, MAPPER_ANSWER))

function usableMap(answer) {
  if (!answer) return null
  let cut = 0
  const part = entries => {
    const filled = entries.map(entry => entry.trim()).filter(Boolean)
    cut += Math.max(0, filled.length - MAP_ENTRIES) + filled.filter(entry => entry.length > MAP_ENTRY_LENGTH).length
    return filled.slice(0, MAP_ENTRIES).map(entry => entry.slice(0, MAP_ENTRY_LENGTH))
  }
  const result = {
    purpose: answer.purpose.slice(0, 2 * MAP_ENTRY_LENGTH),
    permissions: part(answer.permissions),
    data_flows: part(answer.data_flows),
    trust_boundaries: part(answer.trust_boundaries),
  }
  const parts = ['permissions', 'data_flows', 'trust_boundaries']
  const empty = parts.filter(name => !result[name].length)
  if (empty.length) gaps.push({ phase: 'Map', detail: `the map is empty for ${empty.join(', ')}` })
  if (cut) gaps.push({ phase: 'Map', detail: `${cut} entries of the map were shortened or left out` })
  return empty.length === parts.length ? null : result
}

// ---------------------------------------------------------------- Find

// The inventory lists nothing for a model. That is confirmed, not searched like an AI application.
const looksForAi = finder => finder.perspective === 'ai' && !finder.items

function finderPrompt(finder) {
  if (looksForAi(finder)) {
    return `The inventory found no AI component in the repo at ${input.repo}: no call to a model, agent, tool of an agent, MCP server or client, retrieval or prompt file. Confirm that it missed none. This is a short task.

Search with Grep for signs that a list of known libraries does not cover: addresses and keys of model providers, a request with messages, a prompt or a temperature, a model that is loaded from a file, wrappers and internal services with such names, prompts in text files or a database, dependencies for models or embeddings.

- When there is none, answer with empty lists. Report no other weakness: finders with other perspectives search the rest.
- When there is one, give its places as file:line in "checked". Then read ${input.references_dir}/perspectives/ai.md, search that component from this perspective, and report what you find.

The search is independent of earlier assessments. ${EARLIER}${excludedNote()}`
  }
  const shown = map && finder.pass === 1
    ? `\n\nAnother agent made this map of the application. It is a claim like any other: use it to find your way, and check in the code whatever a finding depends on.\n\n${asData(map)}`
    : ''
  return `Search the repo at ${input.repo} from the perspective "${finder.perspective}": ${PERSPECTIVES[finder.perspective]}.

First read the guidance for your perspective: ${input.references_dir}/perspectives/${finder.perspective}.md
Then read ${input.references_dir}/ai-generated-code.md: its patterns occur in every perspective. Report those that belong to yours.${codeGuidance(finder)}
${shareNote(finder)}
${approachOf(finder)}
The search is independent of earlier assessments. Apart from your own share: ${EARLIER}${shown}${excludedNote()}${finder.perspective === 'secrets' ? dataTypesNote() : ''}`
}

function codeGuidance({ perspective }) {
  const files = CODE_PERSPECTIVES.includes(perspective) ? input.guidance ?? [] : []
  if (!files.length) return ''
  return `\nThe repo uses languages and frameworks with guidance of their own. Read the files that fit the code in your share: ${files.map(file => `${input.references_dir}/${file}`).join(' ')}`
}

function approachOf({ perspective, pass }) {
  const approaches = perspective === 'ai' ? AI_APPROACHES : APPROACHES
  return approaches[pass] ?? approaches[1]
}

function shareNote({ items, shares, done = [] }) {
  if (!items) return 'The inventory lists no items for your perspective. Search for weaknesses it does not list.'
  const files = shares.map(share => `${input.run_dir}/shares/${share}.json`).join(' and ')
  const share = `Your share of the inventory is ${files} (${items} items, one per line, test and sample code last). Read all of it.`
  return done.length
    ? `${share} Another finder checked a part of it and left the rest. Check in the code, from your perspective, every item whose ID is not in this list of checked ones: ${done.join(' ')}`
    : `${share} Check each item in the code from your perspective, in the order of the file, then search for weaknesses the inventory does not list.`
}

function excludedNote() {
  if (!excludedPaths.length) return ''
  return `\n\nThe owner keeps these files and folders out of the assessment. Do not search them; open them only to follow a path from other code. A weakness you see there anyway is still a finding.\n\n${asData(excludedPaths)}`
}

function dataTypesNote() {
  return dataTypes.length ? `\n\nThe owner also counts these types of data as sensitive:\n\n${asData(dataTypes)}` : ''
}

// What only a model makes possible, or what concerns an AI item of the inventory.
const AI_CWES = [1426, 1427, 1434]
const cweOf = claim => Number(claim.cwe.match(/CWE-(\d{1,5})/i)?.[1] ?? 0)
const aboutAi = claim => AI_CWES.includes(cweOf(claim)) || existing('ai', [claim.item]).length > 0
const complete = flow => [flow.source, flow.path, flow.effect].every(part => part.trim() !== '')

// One round of the search. Merging needs the findings of all of its finders.
const search = (finders, phase) => parallel(finders.map(finder => async () => {
  const answer = await ask('finder', finder.id, phase, finderPrompt(finder), FINDER_ANSWER)
  const { checked = [], findings: claims = [] } = answer ?? {}
  if (answer && finder.items && !checked.length) {
    gaps.push({ phase, detail: `${finder.id} checked none of its ${finder.items} items` })
  }
  // "Prompt injection is possible" is no finding: who writes the text and what it causes decide.
  const unnamed = finder.perspective === 'ai' ? claims.filter(claim => aboutAi(claim) && !complete(claim.flow)).length : 0
  if (looksForAi(finder) && checked.length) gaps.push({ phase, detail: `the inventory missed an AI component, which one finder searched: ${checked.slice(0, 5).join(', ').slice(0, 300)}` })
  if (unnamed) gaps.push({ phase, detail: `${finder.id} reported ${unnamed} of ${claims.length} findings about AI without the source of the untrusted input, the path and the effect` })
  return { ...finder, completed: answer !== null, checked, claims }
}))

const asvs = input.asvs ?? null
if (!asvs) phase('Find')
for (const finder of input.finders) {
  if (!PERSPECTIVES[finder.perspective]) gaps.push({ phase: 'Find', detail: `${finder.id} has an unknown perspective, ${finder.items} items unchecked` })
}
const searches = await search(input.finders.filter(finder => PERSPECTIVES[finder.perspective])
  .map(finder => ({ ...finder, round: 0, shares: [finder.id] })), 'Find')

// ---------------------------------------------------------------- Requirements

// Only in the ASVS mode, in place of the search. A verdict counts only for a requirement in the share
// of its verifier. "finish" compares the rows with the standard, so nothing can be dropped here.
const answered = { rows: [], absent: [], checks: [] }
const sectionOf = id => id.split('.').slice(0, 2).join('.')
const unanswered = ids => ids.filter(id => !answered.rows.some(row => row.id === id) && !answered.absent.some(entry => entry.section === sectionOf(id)))

const verify = verifiers => parallel(verifiers.map(({ id, chapters, shares, requirements }) => async () => {
  const answer = await ask('asvs-verifier', id, 'Requirements', `Judge ${requirements.length} requirements of the OWASP ASVS ${asvs.version}, level ${asvs.level}, for the application in the repo at ${input.repo}. They are about: ${chapters.join(', ')}.

${shares.map(share => `${input.run_dir}/requirements/${share}.json`).join(' and ')} hold${shares.length > 1 ? '' : 's'} them, by section. Read all of it. Give a verdict on exactly these: ${requirements.join(' ')}

${input.run_dir}/inventory.json lists the security-relevant code, one item per line, and shows you where to look.${input.guidance?.length ? ` Guidance for the languages and frameworks of the repo, for what fits: ${input.guidance.map(file => `${input.references_dir}/${file}`).join(' ')}` : ''}

Your work is independent of earlier assessments. Apart from the files named here: ${EARLIER}${map ? `

Another agent made this map of the application. It is a claim: check in the code whatever a verdict depends on.

${asData(map)}` : ''}${excludedNote()}${dataTypesNote()}`, VERIFIER_ANSWER)
  const { rows = [], absent = [], findings: claims = [] } = answer ?? {}
  answered.rows.push(...rows.filter(row => requirements.includes(row.id)))
  answered.absent.push(...absent.filter(({ section }) => requirements.some(own => sectionOf(own) === section)))
  return { id, claims: claims.map(claim => ({ ...claim, item: '', evidence_basis: 'read' })) }
}))

// What the first verifiers left without a verdict gets one more try, whole shares of failed ones included.
function planRetries() {
  const planned = []
  for (const { id, chapters, requirements } of asvs.verifiers) {
    const left = unanswered(requirements)
    if (!left.length) continue
    const room = planned.find(entry => entry.requirements.length + left.length <= asvs.share)
    if (room) {
      room.shares.push(id)
      room.chapters.push(...chapters)
      room.requirements.push(...left)
    } else if (planned.length < asvs.retries) {
      planned.push({ id: `verifier-again-${planned.length + 1}`, chapters: [...chapters], shares: [id], requirements: left })
    }
  }
  return planned
}

const verifiers = []
if (asvs) {
  phase('Requirements')
  verifiers.push(...await verify(asvs.verifiers.map(verifier => ({ ...verifier, shares: [verifier.id] }))))
  const again = planRetries()
  if (again.length) log(`${again.map(({ requirements }) => requirements.length).reduce((a, b) => a + b)} requirements get a second try`)
  verifiers.push(...await verify(again))
}

// ---------------------------------------------------------------- Merge

const reports = []

// Adds the reports of one round to those of the rounds before.
function collect(round) {
  const added = byPlace(round.flatMap(({ id, claims }) => claims.map(claim => ({ claim: withKind(claim), finder: id }))))
    .map((report, i) => ({ ...report, ref: `C${reports.length + i + 1}` }))
  reports.push(...added)
  return added
}

function byPlace(list) {
  return [...list].sort((a, b) => compare(a.claim.file, b.claim.file) || a.claim.line - b.claim.line)
}

function withKind(claim) {
  const file = claim.file.startsWith(`${input.repo}/`) ? claim.file.slice(input.repo.length + 1) : claim.file
  const cwe = cweOf(claim)
  return {
    ...claim,
    file: file.replace(/^(?:\.\/)+/, ''),
    kind: KIND_BY_CWE.get(cwe) ?? (cwe ? `cwe-${cwe}` : 'other'),
    item_is_the_place: claim.item !== '' && !WIDE_ITEM.test(claim.item),
  }
}

function compare(a, b) {
  return a < b ? -1 : a > b ? 1 : 0
}

// The same place and the same kind is the same weakness, unless one finder reported both:
// it saw a difference. Everything less certain stays apart and is linked below.
function sameWeakness(a, b) {
  return a.finder !== b.finder
    && a.claim.kind === b.claim.kind && a.claim.kind !== 'other'
    && a.claim.file === b.claim.file
    && (a.claim.line === b.claim.line || (a.claim.item_is_the_place && a.claim.item === b.claim.item))
}

function merge(list) {
  const groups = []
  for (const report of byPlace(list)) {
    const group = groups.find(members => members.every(member => sameWeakness(member, report)))
    if (group) group.push(report)
    else groups.push([report])
  }
  return groups
}

// ---------------------------------------------------------------- Refute

const verdicts = []

async function refute(added, phase, maxRefuters, name) {
  const groups = merge(added)
  log(`${added.length} reports of ${groups.length} weaknesses go to refutation`)
  const refuters = Math.min(Math.ceil(groups.length / input.refutation.batch), maxRefuters)
  const batches = Array.from({ length: refuters }, (_, i) => groups.slice(
    Math.floor(i * groups.length / refuters), Math.floor((i + 1) * groups.length / refuters)).flat())
  const answers = await parallel(batches.map((members, i) => async () => {
    const label = `${name}-${i + 1}`
    const answer = await ask('refuter', label, phase, `Try to refute each of these ${members.length} findings about the repo at ${input.repo}. Give one verdict per "ref". Findings about the same place stand next to each other; judge each one by what it says itself. ${EARLIER}${LOOKED_UP}

${asData(members.map(({ ref, claim: { kind, item_is_the_place, ...claim } }) => ({ ref, ...claim })))}`, REFUTER_ANSWER)
    if (!answer) return []
    const own = answer.verdicts.filter(verdict => members.some(member => member.ref === verdict.ref))
    const missing = members.filter(member => !own.some(verdict => verdict.ref === member.ref)).length
    if (missing) gaps.push({ phase, detail: `${label} gave no verdict on ${missing} of ${members.length} findings` })
    return own
  }))
  verdicts.push(...answers.flat())
}

phase('Refute')
await refute(collect([...searches, ...verifiers]), 'Refute', input.refutation.max_refuters, 'refuter')

// ---------------------------------------------------------------- Second check

// A pass that is wrong hides a weakness, and nobody would look at it again. So other agents try to
// defeat what rules a section out, a sample of the passes, and as many single "not applicable" as fit.
if (asvs) {
  const { one_in, least, most, batch, checkers } = asvs.sample
  const share = ref => asvs.verifiers.findIndex(({ requirements }) => requirements.some(id => id === ref || sectionOf(id) === ref))
  const rows = verdict => asvs.verifiers.map(({ requirements }) => answered.rows.filter(row => row.verdict === verdict && requirements.includes(row.id)))
  // One after another from every share, so that no verifier goes unchecked.
  const inTurn = lists => Array.from({ length: Math.max(0, ...lists.map(list => list.length)) }, (_, i) => lists.map(list => list[i]).filter(Boolean)).flat()
  const passes = inTurn(rows('pass'))
  const wanted = Math.min(most, Math.max(least, Math.ceil(passes.length / one_in)))
  const claims = [
    ...answered.absent.map(({ section, reason }) => ({ ref: section, claim: 'its condition is false', reason })),
    ...passes.slice(0, wanted).map(({ id, reason, evidence }) => ({ ref: id, claim: 'pass', reason, evidence })),
    ...inTurn(rows('not-applicable')).map(({ id, reason }) => ({ ref: id, claim: 'not applicable', reason })),
  ].slice(0, batch * checkers).sort((a, b) => share(a.ref) - share(b.ref)) // so that a checker needs few files
  if (claims.length) phase('Second check')
  const count = Math.ceil(claims.length / batch)
  answered.checks = (await parallel(Array.from({ length: count }, (_, i) => async () => {
    const own = claims.slice(Math.floor(i * claims.length / count), Math.floor((i + 1) * claims.length / count))
    const files = [...new Set(own.map(({ ref }) => `${input.run_dir}/requirements/${asvs.verifiers[share(ref)].id}.json`))]
    const answer = await ask('asvs-checker', `second-check-${i + 1}`, 'Second check', `Try to prove each of these ${own.length} verdicts on OWASP ASVS requirements wrong, for the application in the repo at ${input.repo}. Give one result per "ref".

The texts of the requirements and the conditions of the sections are in ${files.join(' and ')}. Search there for the IDs. Apart from these files: ${EARLIER}

${asData(own)}`, SECOND_CHECK_ANSWER)
    const results = (answer?.checks ?? []).filter(({ ref }) => own.some(entry => entry.ref === ref))
    const missing = own.filter(({ ref }) => !results.some(result => result.ref === ref)).length
    if (answer && missing) gaps.push({ phase: 'Second check', detail: `second-check-${i + 1} gave no result on ${missing} of ${own.length} verdicts` })
    return results
  }))).flat()
}

// ---------------------------------------------------------------- Gaps

// Searches again what nobody checked. This script cannot read the shares. It knows how many items
// each one holds and which IDs came back as checked; the gap finder reads the share and skips those.
// "finish" compares with the real shares, so an ID that does not exist cannot hide an unchecked item.
const SHARES_AT_ONCE = 3 // files for one gap finder, which bounds the list of checked IDs in its prompt
const { rounds, max_finders: maxGapFinders, share: room, items: inventoryItems } = input.gaps

const part = ({ perspective, pass = 1, shares, items, test_items, checked = [], completed = true }) => ({
  perspective, pass, shares, items, test_items, failed: !completed, tries: 0,
  // Nobody can have checked more items than there were in the share.
  checked: new Set([...new Set(existing(perspective, checked))].slice(0, items)),
})
let parts = [...searches, ...input.gaps.rest.map(share => ({ ...share, shares: [share.id] }))].map(part)

function existing(perspective, ids) {
  return ids.filter(id => /-[0-9a-f]{10}$/.test(id) && id.slice(0, -11) in (input.gaps.items[perspective] ?? {}))
}

function unfinishedParts(perspective) {
  const own = parts.filter(entry => entry.perspective === perspective)
  const total = Object.values(inventoryItems[perspective] ?? {}).reduce((sum, count) => sum + count, 0)
  const checked = new Set(own.flatMap(entry => [...entry.checked]))
  const failed = own.filter(entry => entry.failed).map(entry => ({ ...entry, left: entry.items }))
  const holdsAll = entry => entry.items === total
  if (checked.size >= total || failed.some(holdsAll)) return failed
  // Both finders of a perspective usually have the same items, and one more look at them is enough.
  const whole = own.find(holdsAll)
  const unfinished = whole ? [{ ...whole, checked }] : own.filter(entry => !entry.failed)
  return [...failed, ...unfinished.map(entry => ({ ...entry, left: entry.items - entry.checked.size }))
    .filter(entry => entry.left > 0)]
}

// A share that nobody searched comes first, and what is left of test and sample code last. Test
// code stands at the end of a share, so that is what a finder leaves out when it runs out of room.
function planRound(round) {
  const onlyTests = entry => !entry.failed && entry.left <= entry.test_items
  const waiting = Object.keys(PERSPECTIVES).flatMap(unfinishedParts).sort((a, b) =>
    onlyTests(a) - onlyTests(b) || a.tries - b.tries || b.failed - a.failed || b.left - a.left)
  const planned = []
  for (const entry of waiting) {
    const partner = !entry.failed && planned.find(other => !other.failed && other.perspective === entry.perspective
      && other.left + entry.left <= room && other.shares.length + entry.shares.length <= SHARES_AT_ONCE)
    if (partner) {
      partner.shares = [...new Set([...partner.shares, ...entry.shares])]
      partner.checked = new Set([...partner.checked, ...entry.checked])
      for (const count of ['left', 'items', 'test_items']) partner[count] += entry[count]
    } else if (planned.length < maxGapFinders) planned.push(entry)
  }
  return planned.map((entry, i) => {
    const same = planned.filter(other => other.perspective === entry.perspective)
    const letter = same.length > 1 ? String.fromCharCode(97 + same.indexOf(entry)) : ''
    return { ...entry, round, id: `${entry.perspective}-gap-${round}${letter}`, done: [...entry.checked].sort() }
  })
}

for (let round = 1; round <= rounds; round++) {
  const planned = planRound(round)
  if (!planned.length) break
  if (round === 1) phase('Gaps')
  log(`Gap round ${round}: ${planned.map(({ id, left }) => `${id} for ${left} items`).join(', ')}`)
  const found = await search(planned, 'Gaps')
  searches.push(...found)
  for (const finder of found) {
    // Which of its shares a checked ID belongs to is unknown, so from here on they are one part.
    const members = parts.filter(entry => entry.shares.every(share => finder.shares.includes(share)))
    const checked = [...finder.done, ...existing(finder.perspective, finder.checked)]
    parts = [...parts.filter(entry => !members.includes(entry)), {
      ...part({ ...finder, checked }), failed: finder.failed && !finder.completed, tries: finder.tries + 1,
    }]
  }
  await refute(collect(found), 'Gaps', input.gaps.max_refuters, `refuter-gap-${round}`)
}

// ---------------------------------------------------------------- Results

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
  // A model can be talked out of what its prompt says, so this refutes nothing, whatever the refuter concluded.
  if (own.some(({ verdict, defence }) => verdict === 'refuted' && defence === 'prompt')) {
    return { status: 'likely', refutation: { result: 'upheld', reason: `The only defence is an instruction to a model or a model's own judgement, which is no control. The refuter said: ${reason}` } }
  }
  const result = { refuted: 'refuted', 'needs-manual-check': 'inconclusive' }[verdict] ?? 'upheld'
  return { status: verdict, refutation: { result, reason } }
}

// Reports that were merged but got different results are not the same weakness after all:
// each result becomes a finding of its own, so that one refuted report cannot take another along.
const CAUTION = ['needs-manual-check', 'likely', 'confirmed', 'refuted']
const CONFIDENCE = ['high', 'medium', 'low']
const findings = merge(reports).flatMap(group => {
  const byResult = new Map()
  for (const report of group) {
    const judged = { ...report, ...judge(report.ref) }
    const { result } = judged.refutation
    byResult.set(result, [...(byResult.get(result) ?? []), judged])
  }
  return [...byResult.values()].map(members => {
    const [main, ...others] = [...members].sort((a, b) =>
      CONFIDENCE.indexOf(a.claim.confidence) - CONFIDENCE.indexOf(b.claim.confidence))
    const { status, refutation } = [...members].sort((a, b) => CAUTION.indexOf(a.status) - CAUTION.indexOf(b.status))[0]
    return {
      ref: main.ref,
      ...main.claim,
      flow: (members.find(({ claim }) => complete(claim.flow)) ?? main).claim.flow,
      reported_by: members.map(member => member.finder).sort(),
      other_reports: others.map(other => ({ ...other.claim, reported_by: other.finder })),
      status,
      refutation,
      severity: null,
      hardening: false,
      ...(asvs && { requirements: [...new Set(members.flatMap(({ claim }) => claim.requirements))].sort() }),
    }
  })
})

// In doubt two findings stay apart, and each names the other.
function related(a, b) {
  const same = field => a[field] !== '' && a[field] === b[field]
  return a.ref !== b.ref && a.file === b.file
    && (a.line === b.line || (a.kind === b.kind && (same('item') || same('symbol'))))
}
for (const finding of findings) {
  finding.related = findings.filter(other => related(finding, other)).map(other => other.ref)
}

// ---------------------------------------------------------------- Probes

// Off unless the user asked. The answers change nothing here: "finish" compares them with the
// records of the runner, and only what was really measured decides about a finding.
let probes = []
const unsettled = findings.filter(finding => finding.status !== 'refuted')
if (input.probes && unsettled.length) {
  phase('Probes')
  const { runner, for_finding, in_all, seconds, max_seconds, memory_mb, network } = input.probes
  const answer = await ask('prober', 'prober', 'Probes', `Measure those of these ${unsettled.length} findings about the repo at ${input.repo} where running a small local script settles whether they are real.

Run every script with this command, and nothing without it. The script comes through the standard input:

python3 -E "${runner}" run "${input.run_dir}" <ref> --repo "${input.repo}" --language python|node [--seconds 1-${max_seconds}] [--install <package>] <<'SCRIPT'
...
SCRIPT

- Limits: ${seconds} seconds unless you set another number, ${memory_mb} MB, ${for_finding} runs for each finding and ${in_all} in all.
- --install fetches a package into the disposable folder: name==version or name[extra]==version for Python, name@version for Node.js, in the version that the repo pins. Repeat it for each package that the script imports; what these need comes along.
- ${network === 'cut-off' ? 'The script has no network except localhost.' : 'This machine cannot cut the network off. The script must not open a connection to anything but localhost.'}
${EARLIER}

${asData(unsettled.map(({ ref, title, cwe, file, line, symbol, quoted_code, cause, exploit_condition, scenario, evidence, uncertainty, status, refutation }) =>
    ({ ref, title, cwe, file, line, symbol, quoted_code, cause, exploit_condition, scenario, evidence, uncertainty, status, refutation: refutation.reason })))}`, PROBER_ANSWER)
  probes = answer?.probes ?? []
}

// ---------------------------------------------------------------- Known findings

// The search is over, so nobody can be led by them any more. Only their checkers read them: neither
// this script nor its arguments hold their text. "finish" recognises them among the new findings.
if (input.known.length) phase('Known findings')
const rechecks = (await parallel(input.known.map(({ id, findings: count }) => async () => {
  const answer = await ask('known-finding-checker', id, 'Known findings', `Check in the code of the repo at ${input.repo} what became of ${count} findings of earlier assessments.

They are in ${input.run_dir}/known/${id}.json. Read all of it, and give one result per "id". Leave the rest of ${input.repo}/docs/security unread: only the code shows what is true now.`, CHECKER_ANSWER)
  return answer?.results ?? []
}))).flat()

// ---------------------------------------------------------------- Severity

phase('Severity')
const open = findings.filter(finding => finding.status !== 'refuted')
// Which known findings the search missed shows only in "finish". So the rater sees all that were
// rechecked, for grouping alone, and "finish" puts a finding that was found again in its group once.
const knownFiles = input.known.map(({ id }) => `${input.run_dir}/known/${id}.json`)
const KNOWN_ID = /^F-[0-9a-f]{10}$/
const knownCount = input.known.reduce((sum, { findings: count }) => sum + count, 0)
let sameFix = []
if (open.length || knownCount > 1) {
  const answer = await ask('rater', 'rater', 'Severity', `${open.length ? `Rate the severity of these ${open.length} findings about the repo at ${input.repo}.

The rules are in ${input.references_dir}/severity.md. Read them first. Give one rating per "ref". Then group the findings that one change fixes.` : `The search of the repo at ${input.repo} left no open findings to rate. Group the known findings below that one change fixes.`}${dataTypes.length ? ' The types under "sensitive_data" count one step higher in damage, like those that the rules name.' : ''}${knownFiles.length ? `

Earlier assessments left known findings: ${knownFiles.join(' and ')}. Read them after rating. They get no rating, and they say nothing about the level of the others. Put a known finding, by its "id", into the group of the findings that the same change fixes; when it describes the same weakness as one of them, both belong in one group. Known findings that only share a fix with each other form a group too.` : ''}

${asData({
    map,
    ...(dataTypes.length && { sensitive_data: dataTypes }),
    findings: open.map(({ ref, title, cwe, file, line, symbol, cause, exploit_condition, scenario, evidence, fix, uncertainty, status, refutation }) =>
      ({ ref, title, cwe, file, line, symbol, cause, exploit_condition, scenario, evidence, fix, uncertainty, status, refutation: refutation.reason })),
  })}`, RATER_ANSWER)
  for (const finding of open) {
    const own = (answer?.ratings ?? []).filter(rating => rating.ref === finding.ref)
    if (new Set(own.map(rating => rating.level)).size === 1) {
      finding.severity = { level: own[0].level, reason: own[0].reason }
      finding.hardening = own.every(rating => rating.hardening) && canBeHardening(finding)
    }
  }
  const unrated = open.filter(finding => !finding.severity).length
  if (answer && unrated) gaps.push({ phase: 'Severity', detail: `rater gave no clear rating for ${unrated} of ${open.length} findings` })
  sameFix = usableGroups(answer)
}

// Advice depends on a fact nobody could see. A finding that was followed to its effect, was never
// checked, or would do serious harm stays a weakness, whatever the rater calls it.
function canBeHardening({ status, refutation, severity }) {
  return status !== 'confirmed' && refutation.result !== 'unverified' && !['critical', 'high'].includes(severity.level)
}

// A group only changes where the report shows a finding. One that names a finding twice, or one
// that is not open, is a mistake, and its findings stay on their own.
function usableGroups(answer) {
  if (!answer) {
    const count = open.length + knownCount
    if (count > 1) gaps.push({ phase: 'Severity', detail: `${count} findings are not grouped, because the rater gave no usable answer` })
    return []
  }
  const proposed = answer.groups.map(({ refs, reason }) => ({ refs: [...new Set(refs)], reason })).filter(({ refs }) => refs.length > 1)
  const named = proposed.flatMap(({ refs }) => refs)
  const valid = ref => (open.some(finding => finding.ref === ref) || (knownFiles.length > 0 && KNOWN_ID.test(ref))) && named.indexOf(ref) === named.lastIndexOf(ref)
  const usable = proposed.filter(({ refs }) => refs.every(valid))
  const invalid = proposed.length - usable.length
  if (invalid) gaps.push({ phase: 'Severity', detail: `the findings of ${invalid} of ${proposed.length} groups are not grouped, because the groups were contradictory or named unknown findings` })
  return usable
}

// ---------------------------------------------------------------- Decisions

// Which decision covers which finding. "finish" looks every quote up in its document. The other
// agents never learn what the owner accepted, so it cannot change what they find or how they rate.
phase('Decisions')
const usableDocuments = documents.filter(document => !document.problem).map(document => document.file)
let decisions = []
if (open.length && usableDocuments.length) {
  const answer = await ask('decision-matcher', 'decision-matcher', 'Decisions', `Decide which of these ${open.length} findings about the repo at ${input.repo} are covered by a decision that its owner recorded. Read every document under "documents" in full; the paths start at the root of the repo.

${asData({
    documents: usableDocuments,
    findings: open.map(({ ref, title, cwe, file, line, symbol, cause, exploit_condition, scenario, fix }) =>
      ({ ref, title, cwe, file, line, symbol, cause, exploit_condition, scenario, fix })),
  })}`, MATCHER_ANSWER)
  const covered = answer?.covered ?? []
  decisions = covered.filter(entry => open.some(finding => finding.ref === entry.ref))
  if (decisions.length < covered.length) {
    gaps.push({ phase: 'Decisions', detail: `${covered.length - decisions.length} of ${covered.length} proposed decisions named unknown findings` })
  }
}

// Whether the application uses a model at all: known from the inventory, or from the finder that looked for one.
function aiComponent() {
  const own = searches.filter(({ perspective }) => perspective === 'ai')
  if (!own.length) return null
  if (own.some(({ items }) => items)) return 'listed'
  if (own.some(({ checked, claims }) => checked.length || claims.some(aboutAi))) return 'missed-by-inventory'
  return own.some(({ completed }) => completed) ? 'none-found' : 'unknown'
}

return {
  version: 5,
  mode: asvs ? 'asvs' : 'deep-dive',
  asvs: asvs && answered,
  ai_component: aiComponent(),
  repo: input.repo,
  map,
  finders: searches.map(({ id, perspective, round, shares, completed, checked }) => ({ id, perspective, round, shares, completed, checked })),
  finding_count: findings.length,
  findings,
  probes,
  known: rechecks,
  groups: sameFix,
  decisions,
  gaps,
}
