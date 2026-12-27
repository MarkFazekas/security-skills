// The reference files: finders are led to those that fit the repo, and every one of them can be read.
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { finders, rules } from './answers.mjs'
import { assess, ROOT } from './harness.mjs'

const REFERENCES = join(ROOT, 'skills/security-assessment/references')

test('finders get the guidance for the frameworks of the repo, and no other', async t => {
  const run = await assess(t, {
    files: { 'pyproject.toml': '[project]\ndependencies = ["fastapi>=0.130"]\n', 'app.py': 'eval(x)\n', 'web/index.ts': 'eval(x)\n' },
    agents: { finder: finders({}), refuter: rules('likely') },
  })
  const led = label => [...run.calls.find(call => call.label === label).prompt.matchAll(/\/references\/(code\/\w+\.md)/g)].map(match => match[1])
  assert.deepEqual(led('injection-1'), ['code/python.md', 'code/typescript.md', 'code/fastapi.md'])
  assert.deepEqual(led('authorization-2'), led('injection-1'))
  assert.deepEqual(led('supply-chain-1'), [])
})

test('every link between the documents of the skill leads somewhere, and no reference is long', () => {
  const documents = [join(ROOT, 'README.md'), join(ROOT, 'docs/formats.md'), join(ROOT, 'skills/security-assessment/SKILL.md'),
    ...readdirSync(REFERENCES, { recursive: true }).filter(name => name.endsWith('.md')).map(name => join(REFERENCES, name))]
  for (const document of documents) {
    const text = readFileSync(document, 'utf8')
    for (const [, link] of text.matchAll(/\]\((?!https?:|#)([^)#\s]+)(?:#[^)]*)?\)/g)) {
      assert.ok(existsSync(join(dirname(document), link)), `${document} links to ${link}`)
    }
    if (document.startsWith(REFERENCES)) assert.ok(text.length < 9_000, `${document} has ${text.length} characters`)
  }
})
