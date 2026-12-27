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
export const rules = (verdict, reason = 'Checked in the code.') => ({ prompt }) => ({
  verdicts: refs(prompt).map(ref => ({ ref, verdict, reason })),
})

/** The references of the findings a refuter was asked about. */
export const refs = prompt => [...prompt.matchAll(/"ref": "([^"]+)"/g)].map(match => match[1])

/** A rater that gives every finding in its prompt the same level. */
export const rates = (level, reason = 'Anyone can reach it.') => ({ prompt }) => ({
  ratings: refs(prompt).map(ref => ({ ref, level, reason })),
})

/** The findings in the prompt of a refuter or rater, as data. */
export const claims = prompt => {
  const data = JSON.parse(prompt.match(/<data-from-assessed-repo>\n([\s\S]*)\n<\/data-from-assessed-repo>/)[1])
  return data.findings ?? data
}

/** Answers of the agents that a test does not mention. */
export const DEFAULTS = {
  mapper: {
    purpose: 'A web application with public comments.',
    permissions: ['Anonymous visitors may post comments.'],
    data_flows: ['Comment text goes from the request to the database.'],
    trust_boundaries: ['Between the internet and the web server; nothing is checked there.'],
  },
  rater: rates('medium'),
}
