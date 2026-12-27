// Scripted agent answers shared by the tests.

/** The planted weakness in the quadratic-regex sample, as a finder reports it. */
export const quadraticRegex = {
  title: 'Quadratic regex on the comment text',
  cwe: 'CWE-1333',
  item: '',
  file: 'comments.py',
  line: 7,
  symbol: 'TRAILING_SPACE',
  quoted_code: 'TRAILING_SPACE = re.compile(r"\\s+$")',
  cause: 'The pattern is retried from every space in a run of spaces.',
  exploit_condition: 'Anyone can post a comment, and its length is not limited.',
  scenario: 'A comment with 100,000 spaces followed by a letter blocks a worker.',
  flow: { source: '', path: '', effect: '' },
  evidence: 'clean_comment passes the request text to TRAILING_SPACE.sub.',
  evidence_basis: 'read',
  confidence: 'high',
  fix: 'Use str.rstrip() and limit the comment length.',
  verification: 'Time clean_comment on 100,000 spaces and a letter: well under a second.',
  uncertainty: 'A proxy in front of the application may limit the body size.',
}

/** Every finder checked its whole share; the first one for resource exhaustion reports the findings. */
export const reports = (...findings) => finders({ 'resource-exhaustion-1': findings })

/** Every finder checked its whole share and reports the findings listed under its ID. */
export const finders = byFinder => ({ label, share }) => ({
  checked: share.items.map(item => item.id),
  findings: byFinder[label] ?? [],
})

/** A refuter that gives every finding in its prompt the same verdict. */
export const rules = (verdict, reason = 'Checked in the code.', defence = 'none') => ({ prompt }) => ({
  verdicts: refs(prompt).map(ref => ({ ref, verdict, defence, reason })),
})

/** The references of the findings a refuter was asked about. */
export const refs = prompt => [...prompt.matchAll(/"ref": "([^"]+)"/g)].map(match => match[1])

/** A rater that gives every finding in its prompt the same level, and groups nothing. */
export const rates = (level, reason = 'Anyone can reach it.') => ({ prompt }) => ({
  ratings: refs(prompt).map(ref => ({ ref, level, reason, hardening: false })), groups: [],
})

/**
 * A rater that knows the findings by title: `levels` maps a title to its level, `hardening` lists
 * titles, and `groups` lists arrays of titles, those of known findings included. A title that no
 * finding has is passed on as it is.
 */
export const ratesByTitle = (levels, { groups = [], hardening = [] } = {}) => ({ prompt, known }) => {
  const open = claims(prompt)
  const ref = title => open.find(claim => claim.title === title)?.ref ?? known.find(finding => finding.title === title)?.id ?? title
  return {
    ratings: open.filter(({ title }) => title in levels).map(claim => ({
      ref: claim.ref, level: levels[claim.title], reason: `${claim.title} reason.`, hardening: hardening.includes(claim.title),
    })),
    groups: groups.map(titles => ({ refs: titles.map(ref), reason: `One change fixes ${titles.join(' and ')}.` })),
  }
}

/** The findings in the prompt of a refuter or rater, as data. */
export const claims = prompt => {
  const data = JSON.parse(prompt.match(/<data-from-assessed-repo>\n([\s\S]*)\n<\/data-from-assessed-repo>/)[1])
  return data.findings ?? data
}

/**
 * A known-finding checker. `byTitle` maps the title of a known finding to what differs from "still
 * open, and nothing to show for it"; null leaves the answer out.
 */
export const rechecks = (byTitle = {}) => ({ known }) => ({
  results: known.filter(({ title }) => byTitle[title] !== null).map(({ id, title }) => ({
    id, result: 'open', reason: 'The code is as before.', file: '', line: 0, symbol: '', quoted_code: '', ...byTitle[title],
  })),
})

/** Answers of the agents that a test does not mention. */
export const DEFAULTS = {
  mapper: {
    purpose: 'A web application with public comments.',
    permissions: ['Anonymous visitors may post comments.'],
    data_flows: ['Comment text goes from the request to the database.'],
    trust_boundaries: ['Between the internet and the web server; nothing is checked there.'],
  },
  rater: rates('medium'),
  'known-finding-checker': rechecks(),
}
