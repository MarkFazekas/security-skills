// An app with two weaknesses, and helpers to assess it several times.
import assert from 'node:assert/strict'
import { cpSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { quadraticRegex, rechecks, reports, rules } from './answers.mjs'
import { assess, makeRepo } from './harness.mjs'

export const CODE = `import re
from db import query

def clean(text):
    return re.sub("\\\\s+$", "", text)

def order(number):
    return query("SELECT * FROM orders WHERE number = '" + number + "'")
`
export const SQL = `return query("SELECT * FROM orders WHERE number = '" + number + "'")`
export const FIXED = 'return query("SELECT * FROM orders WHERE number = %s", number)'
export const claim = (title, line, more) => ({ ...quadraticRegex, title, file: 'app.py', line, symbol: '', quoted_code: `line ${line}`, ...more })
export const sql = (more = {}) => claim('SQL injection in order', 8, { cwe: 'CWE-89', symbol: 'order', quoted_code: SQL, ...more })
export const regex = (more = {}) => claim('Slow regex', 5, { symbol: 'clean', ...more })

export const byTitle = run => Object.fromEntries(run.findings.findings.map(finding => [finding.title, finding]))
export const section = (report, name) => report.split(`\n## ${name}\n`)[1].split('\n## ')[0]
export const only = run => {
  assert.equal(run.findings.findings.length, 1, JSON.stringify(run.findings.findings.map(f => [f.title, f.id])))
  return run.findings.findings[0]
}
export const edit = (repo, change) => writeFileSync(join(repo, 'app.py'), change(readFileSync(join(repo, 'app.py'), 'utf8')))

/** An assessment that reports `found`; afterwards `change` can edit its findings file. */
export async function first(t, { found = [sql()], files = {}, change, ...agents } = {}) {
  const run = await assess(t, { files: { 'app.py': CODE, ...files }, agents: { finder: reports(...found), refuter: rules('likely'), ...agents } })
  if (change) {
    for (const finding of run.findings.findings) change(finding)
    writeFileSync(join(run.runDir, 'findings.json'), JSON.stringify(run.findings))
  }
  return run
}
/** A copy of an assessed repo, so that several cases can go on from one assessment. */
export function copy(t, run) {
  const repo = makeRepo(t, {})
  cpSync(run.repo, repo, { recursive: true })
  return { ...run, repo }
}
/** Runs every case of a table as a test of its own, several at a time. */
export const each = (t, cases, body) => Promise.all(Object.entries(cases).map(([name, value]) => t.test(name, t => body(t, value))))
export const again = (t, { repo }, { found = [], checker = rechecks(), ...agents } = {}) => assess(t, {
  repo, agents: { finder: reports(...found), refuter: rules('likely'), 'known-finding-checker': checker, ...agents },
})
export const old = finding => { finding.first_seen = '2026-01-10' }
