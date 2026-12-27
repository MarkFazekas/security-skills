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

/** A finder that checked its whole share and reports the given findings. */
export const reports = (...findings) => ({ inventory }) => ({
  checked: inventory.items.map(item => item.id),
  findings,
})

/** A refuter that gives every finding in its prompt the same verdict. */
export const rules = (verdict, reason = 'Checked in the code.') => ({ prompt }) => ({
  verdicts: refs(prompt).map(ref => ({ ref, verdict, reason })),
})

/** The references of the findings a refuter was asked about. */
export const refs = prompt => [...prompt.matchAll(/"ref": "([^"]+)"/g)].map(match => match[1])
