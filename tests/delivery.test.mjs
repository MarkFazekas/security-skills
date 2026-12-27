// The way to production, operations and personal data: what finders are given, and what only somebody with access can check.
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { finders, quadraticRegex, ratesByTitle, refs } from './answers.mjs'
import { assess } from './harness.mjs'

const files = {
  '.github/workflows/label.yml': 'on: pull_request_target\njobs:\n  a:\n    steps:\n      - run: echo "${{ github.event.pull_request.title }}"\n',
  '.github/workflows/deploy.yml': 'on:\n  push:\n    branches: [main]\njobs:\n  deploy:\n    environment: production\n',
  Dockerfile: 'FROM python:3\nARG TOKEN\nCOPY . .\n',
  'requirements.txt': 'celery\n',
  'app/tasks.py': 'import logging\nfrom celery import shared_task\nlogger = logging.getLogger()\n@shared_task\ndef delete_inactive_users(user):\n    logger.info("gone %s", user)\n',
}
const finding = (title, cwe, file, line, quoted_code, more = {}) =>
  ({ ...quadraticRegex, title, cwe, file, line, quoted_code, symbol: '', ...more })
const command = 'gh api repos/acme/shop/rules/branches/main'

const assessed = t => assess(t, { files, agents: {
  finder: finders({
    'supply-chain-1': [
      finding('The title of a pull request runs as a script', 'CWE-94', '.github/workflows/label.yml', 5, '- run: echo "${{ github.event.pull_request.title }}"'),
      finding('One person can deploy alone', 'CWE-284', '.github/workflows/deploy.yml', 3, 'branches: [main]', { uncertainty: `Check: ${command}` }),
    ],
    'business-logic-1': [finding('Nobody notices when the deletion fails', 'CWE-778', 'app/tasks.py', 4, '@shared_task', { uncertainty: 'Check: the alert rules of the queue.' })],
    'secrets-1': [finding('A whole user is logged', 'CWE-359', 'app/tasks.py', 6, 'logger.info("gone %s", user)')],
  }),
  refuter: ({ prompt }) => ({ verdicts: refs(prompt).map((ref, i, all) => ({
    ref, defence: 'none', reason: 'Checked in the code.',
    verdict: /"uncertainty": "Check:/.test(prompt.split(`"ref": "${ref}"`)[1].split('"ref": ')[0]) ? 'needs-manual-check' : 'confirmed',
  })) }),
  rater: ratesByTitle({
    'The title of a pull request runs as a script': 'high', 'One person can deploy alone': 'low',
    'Nobody notices when the deletion fails': 'low', 'A whole user is logged': 'medium',
  }),
} })

test('delivery, operations and personal data, from the places to check to the report', async t => {
  const run = await assessed(t)
  const share = name => JSON.parse(readFileSync(join(run.runDir, 'shares', `${name}.json`), 'utf8')).items.map(item => `${item.file}:${item.line} ${item.kind}`)
  assert.deepEqual(share('supply-chain-1'), ['.github/workflows/deploy.yml:1 ci-workflow', '.github/workflows/label.yml:1 ci-workflow', 'Dockerfile:1 docker', 'requirements.txt:1 dependency-manifest'])
  assert.deepEqual(share('secrets-1'), ['app/tasks.py:5 data-job', 'app/tasks.py:6 sensitive-log'])
  assert.deepEqual(share('business-logic-1'), ['app/tasks.py:4 background-job'])

  // Each perspective leads to its topics in files of their own, so that a finder loads only what fits.
  const topics = name => {
    const hub = run.calls.find(call => call.label === `${name}-1`).prompt.match(/\/\S*\/perspectives\/[\w-]+\.md/)[0]
    return [...readFileSync(hub, 'utf8').matchAll(/\]\(([^)#]+\.md)\)/g)].map(match => join(dirname(hub), match[1])).filter(existsSync).map(path => path.split('/references/')[1])
  }
  assert.deepEqual(topics('supply-chain'), ['delivery/github-actions.md', 'delivery/dependencies.md', 'delivery/docker.md', 'toolchain.md'])
  assert.deepEqual([topics('business-logic'), topics('secrets')], [['delivery/operations.md'], ['privacy.md']])

  // What the repo cannot show is marked for a manual check, with the place to look it up.
  const { report, findings } = run
  const deploy = findings.findings.find(entry => entry.title === 'One person can deploy alone')
  assert.deepEqual([deploy.status, deploy.uncertainty], ['needs-manual-check', `Check: ${command}`])
  // A low finding has only a line in the report, and the line has to say what to do.
  const [line, more] = report.split('\n').slice(report.split('\n').findIndex(text => text.includes('One person can deploy alone')))
  assert.match(line, /Low, Needs manual check/)
  assert.ok(more.startsWith('  - Not certain: Check: ') && more.includes(command), more)
  assert.match(report, /Not certain: Check: the alert rules of the queue\./)
  // A confirmed one needs no such line.
  assert.match(report, /^### A whole user is logged$/m)
})
