// Runs a whole assessment without a model: the real scripts and the real workflow
// script, with scripted answers in place of the agents. See "Tests" in the README.
import { execFile, spawnSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import vm from 'node:vm'
import { DEFAULTS } from './answers.mjs'

export const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const SCRIPTS = join(ROOT, 'skills/security-assessment/scripts')
const PLUGIN = JSON.parse(readFileSync(join(ROOT, '.claude-plugin/plugin.json'), 'utf8')).name
const COMPILED = mkdtempSync(join(tmpdir(), 'compiled-')) // keeps the plugin's folder clean and saves time
process.on('exit', () => rmSync(COMPILED, { recursive: true, force: true }))
const SCHEMA_LIMIT = 4096 // characters; auto mode refuses to start an agent with a larger schema

const command = (name, args) => ['python3', ['-E', '-X', `pycache_prefix=${COMPILED}`, join(SCRIPTS, name), ...args]]

/** Runs one of the skill's scripts. Throws with its error output when it fails. */
export function script(name, args, { cwd, env } = {}) {
  const run = spawnSync(...command(name, args), {
    cwd, env: { ...process.env, ...env }, encoding: 'utf8',
  })
  if (run.error) throw run.error
  if (run.status !== 0) throw new Error(`${name} exited with ${run.status}: ${run.stderr}`)
  return run.stdout
}

/** The same without blocking, so that tests with `concurrency` can run side by side. */
const scriptAside = async (name, args, cwd) =>
  (await promisify(execFile)(...command(name, args), { cwd, encoding: 'utf8', maxBuffer: 50_000_000 })).stdout

/** Makes a disposable repo from a folder in tests/samples, inline files, or both. */
export function makeRepo(t, { sample, files = {} }) {
  const repo = mkdtempSync(join(tmpdir(), 'assessed-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  if (sample) cpSync(join(ROOT, 'tests/samples', sample), repo, { recursive: true })
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  return repo
}

/**
 * Assesses a repo from inventory to report. `repo` is a folder of an earlier run or of makeRepo;
 * without it, a new one is made from `sample` and `files`.
 *
 * `agents` maps an agent name (a file in agents/) to its scripted answer: a value, or a
 * function of { prompt, label, inventory, share, known, call }, where `share` holds the items of the
 * share files that a finder's prompt names, `known` the findings of the file that the prompt of a
 * known-finding checker names, and `call` counts that agent's calls from 0. null
 * stands for an agent that died; a thrown error for a failed call. The mapper and the rater
 * have an ordinary answer by default (DEFAULTS in answers.mjs). `options` are extra arguments of prepare.
 */
export async function assess(t, { repo = null, sample, files, agents, options = [] }) {
  repo ??= makeRepo(t, { sample, files })
  const args = JSON.parse(await scriptAside('assessment.py', ['prepare', repo, ...options], repo))
  const inventory = readJson(join(args.run_dir, 'inventory.json'))
  const calls = []
  const result = await runWorkflow('deep-dive', args, fakeAgent({ ...DEFAULTS, ...agents }, inventory, calls))
  // The Workflow tool leaves the result in a file of its own.
  const resultFile = join(makeRepo(t, {}), 'output.json')
  writeFileSync(resultFile, JSON.stringify({ result }))
  await scriptAside('assessment.py', ['finish', args.run_dir, resultFile], repo)
  return {
    repo, runDir: args.run_dir, resultFile, args, inventory, calls,
    findings: readJson(join(args.run_dir, 'findings.json')),
    report: readFileSync(join(args.run_dir, 'report.md'), 'utf8'),
  }
}

function fakeAgent(answers, inventory, calls) {
  return async (prompt, opts = {}) => {
    const [plugin, name] = (opts.agentType ?? '').split(':')
    if (plugin !== PLUGIN || !existsSync(join(ROOT, 'agents', `${name}.md`))) {
      throw new Error(`unknown agent type: ${opts.agentType}`)
    }
    if (JSON.stringify(opts.schema).length > SCHEMA_LIMIT) throw new Error(`schema of ${name} is too large`)
    if (!(name in answers)) throw new Error(`the test has no answer for agent: ${name}`)
    const call = calls.filter(c => c.agent === name).length
    calls.push({ agent: name, label: opts.label, prompt })
    const answer = typeof answers[name] === 'function'
      ? await answers[name]({ prompt, label: opts.label, inventory, share: shareIn(prompt), known: knownIn(prompt), call })
      : answers[name]
    if (answer === null) return null
    const problem = mismatch(answer, opts.schema, 'answer')
    if (problem) throw new Error(`${name} gave up after invalid output: ${problem}`)
    return structuredClone(answer)
  }
}

function shareIn(prompt) {
  const files = prompt.match(/\/\S*\/shares\/[\w-]+\.json/g) ?? []
  return { items: files.flatMap(path => readJson(path).items) }
}

function knownIn(prompt) {
  const path = prompt.match(/\/\S*\/known\/[\w-]+\.json/)?.[0]
  return path ? readJson(path).findings : []
}

/** Runs a workflow script under the limits of the real runtime: no imports, files, clock or randomness. */
export async function runWorkflow(name, args, agent) {
  const source = readFileSync(join(ROOT, 'workflows', `${name}.js`), 'utf8')
  if (/\bimport\s*\(/.test(source)) throw new Error('a workflow cannot load modules')
  if (!source.startsWith('export const meta = ')) throw new Error('a workflow must start with its meta block')
  const settle = task => Promise.resolve().then(task).catch(() => null)
  const context = vm.createContext({
    agent,
    phase() {},
    log() {},
    parallel: tasks => Promise.all(tasks.map(settle)),
    pipeline: (items, ...stages) => Promise.all(items.map((item, i) => settle(async () => {
      let value = item
      for (const stage of stages) value = await stage(value, item, i)
      return value
    }))),
  })
  vm.runInContext(`
    globalThis.args = JSON.parse(${JSON.stringify(JSON.stringify(args))})
    Math.random = Date.now = () => { throw new Error('not available in a workflow') }
    Date = new Proxy(Date, {
      construct(target, given) {
        if (!given.length) throw new Error('not available in a workflow')
        return new target(...given)
      },
    })
  `, context)
  const body = source.replace('export const meta', 'const meta')
  const result = await vm.runInContext(`(async () => {${body}\n})()`, context, { filename: `${name}.js` })
  return JSON.parse(JSON.stringify(result))
}

/** Says where a value breaks a schema. Covers the JSON Schema keywords our agents use. */
function mismatch(value, schema, at) {
  const types = {
    object: v => v !== null && typeof v === 'object' && !Array.isArray(v),
    array: Array.isArray,
    string: v => typeof v === 'string',
    integer: Number.isInteger,
    boolean: v => typeof v === 'boolean',
  }
  if (!types[schema.type]) throw new Error(`the harness does not know schema type ${schema.type}`)
  if (!types[schema.type](value)) return `${at} is not of type ${schema.type}`
  if (schema.enum && !schema.enum.includes(value)) return `${at} is not one of ${schema.enum.join(', ')}`
  if (schema.type === 'array') {
    return value.map((v, i) => mismatch(v, schema.items, `${at}[${i}]`)).find(Boolean)
  }
  if (schema.type === 'object') {
    const missing = (schema.required ?? []).find(key => !(key in value))
    if (missing) return `${at}.${missing} is missing`
    return Object.entries(value)
      .map(([key, v]) => schema.properties[key] ? mismatch(v, schema.properties[key], `${at}.${key}`) : `${at}.${key} is unknown`)
      .find(Boolean)
  }
}

export const readJson = path => JSON.parse(readFileSync(path, 'utf8'))
