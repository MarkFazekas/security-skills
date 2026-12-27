// Runs a whole assessment without a model: the real scripts and the real workflow
// script, with scripted answers in place of the agents. See "Tests" in the README.
import { AssertionError } from 'node:assert'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'
import vm from 'node:vm'
import { DEFAULTS } from './answers.mjs'

export const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const SCRIPTS = join(ROOT, 'skills/security-assessment/scripts')
const PLUGIN = JSON.parse(readFileSync(join(ROOT, '.claude-plugin/plugin.json'), 'utf8')).name
const COMPILED = mkdtempSync(join(tmpdir(), 'compiled-')) // keeps the plugin's folder clean and saves time
process.on('exit', () => [COMPILED, PROGRAMS].forEach(folder => rmSync(folder, { recursive: true, force: true })))
// What the scripts can find on this machine must not decide what a test sees: only Git is there.
export const PROGRAMS = mkdtempSync(join(tmpdir(), 'programs-'))
symlinkSync(process.env.PATH.split(delimiter).map(folder => join(folder, 'git')).find(existsSync), join(PROGRAMS, 'git'))
const SCHEMA_LIMIT = 4096 // characters; auto mode refuses to start an agent with a larger schema

const PYTHON = execFileSync('python3', ['-E', '-c', 'import sys; print(sys.executable)'], { encoding: 'utf8' }).trim()
const command = (name, args) => [PYTHON, ['-E', '-X', `pycache_prefix=${COMPILED}`, join(SCRIPTS, name), ...args]]

/** Runs one of the skill's scripts, with the command `through` in front of it. Throws with its error output when it fails. */
export function script(name, args, { cwd, env, input, through = [] } = {}) {
  const [program, options] = command(name, args)
  const [first, ...rest] = [...through, program, ...options]
  const run = spawnSync(first, rest, {
    cwd, env: { ...process.env, PATH: PROGRAMS, ...env }, input, encoding: 'utf8',
  })
  if (run.error) throw run.error
  if (run.status !== 0) throw new Error(`${name} exited with ${run.status}: ${run.stderr}`)
  return run.stdout
}

/**
 * The same without starting Python again: one process for each test file has the scripts loaded and
 * forks for every call. It takes one call at a time, so that the tests do not overload the machine.
 */
export function quickScript(name, args, { cwd = ROOT, env = {} } = {}) {
  const call = queue.then(async () => {
    server ??= startServer()
    const answer = await server.ask({ name: name.replace(/\.py$/, ''), args, cwd, env: { PATH: PROGRAMS, ...env } })
    if (answer.status !== 0) throw new Error(`${name} exited with ${answer.status}: ${answer.stderr}`)
    return answer.stdout
  })
  queue = call.catch(() => {})
  return call
}
let queue = Promise.resolve()
let server = null

function startServer() {
  const child = spawn(PYTHON, ['-E', '-X', `pycache_prefix=${COMPILED}`, join(ROOT, 'tests/scripts.py'), SCRIPTS], {
    stdio: ['pipe', 'pipe', 'inherit'],
  })
  const lines = createInterface({ input: child.stdout })
  // It ends with its input. Between calls it must not keep the tests from ending.
  const hold = on => [child, child.stdin, child.stdout].forEach(handle => on ? handle.ref() : handle.unref())
  hold(false)
  return {
    ask: request => new Promise((resolve, reject) => {
      hold(true)
      const ended = () => {
        server = null
        reject(new Error('tests/scripts.py stopped'))
      }
      child.once('exit', ended)
      lines.once('line', line => {
        child.off('exit', ended)
        hold(false)
        resolve(JSON.parse(line))
      })
      child.stdin.write(`${JSON.stringify(request)}\n`)
    }),
  }
}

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
 * share files that a finder's prompt names, `known` the findings of the known-finding files that a
 * prompt names, and `call` counts that agent's calls from 0. null
 * stands for an agent that died; a thrown Error for a failed call, while a failed assertion fails the test. The mapper and the rater
 * have an ordinary answer by default (DEFAULTS in answers.mjs). `options` are extra arguments of prepare.
 * `mode: 'asvs'` judges the requirements of the ASVS instead; a verifier's answer gets the sections of its
 * share as `sections`, and `ids`, the requirements that its prompt asks for.
 * `separate` starts Python for each script, like a user does.
 * `env` adds environment variables, such as a PATH with fake scanners (tests/programs.mjs).
 */
export async function assess(t, { repo = null, sample, files, agents, options = [], env, separate = false, mode = 'deep-dive' }) {
  const run = separate ? script : quickScript
  repo ??= makeRepo(t, { sample, files })
  if (mode === 'asvs' && !options.includes('--asvs')) options = ['--asvs', ...options]
  const args = JSON.parse(await run('assessment.py', ['prepare', repo, '--approved-agents', '99', ...options], { cwd: repo, env }))
  const inventory = readJson(join(args.run_dir, 'inventory.json'))
  const calls = []
  const mistakes = []
  const result = await runWorkflow('deep-dive', args, fakeAgent({ ...DEFAULTS, ...agents }, inventory, calls, mistakes))
  if (mistakes.length) throw mistakes[0]
  // The Workflow tool leaves the result in a file of its own.
  const resultFile = join(makeRepo(t, {}), 'output.json')
  writeFileSync(resultFile, JSON.stringify({ result }))
  await run('assessment.py', ['finish', args.run_dir, resultFile, '--repo', repo], { cwd: repo, env })
  return {
    repo, runDir: args.run_dir, resultFile, args, inventory, calls,
    findings: readJson(join(args.run_dir, 'findings.json')),
    report: readFileSync(join(args.run_dir, 'report.md'), 'utf8'),
  }
}

/**
 * Checks files that steer an AI assistant, from the look at them to the verdict. `target` is a path in the
 * repo made from `files`, `agents` works as in assess(), and a reviewer's answer gets { files, bundles,
 * signals, starts } of its list as `seen`. `workflow: false` leaves the agents out.
 */
export async function trustCheck(t, { files, target = '', cwd, agents = {}, workflow = true, save = false }) {
  const repo = makeRepo(t, { files })
  cwd ??= makeRepo(t, {})
  const looked = JSON.parse(await quickScript('toolchain.py', ['look', join(repo, target)], { cwd }))
  const calls = []
  const mistakes = []
  const options = []
  const seen = readJson(join(looked.work_folder, 'seen.json'))
  const copies = Object.fromEntries(seen.files.map(({ path, copy }) => [path, readFileSync(join(looked.work_folder, copy), 'utf8')]))
  const bundles = Object.fromEntries(readdirSync(join(looked.work_folder, 'files')).filter(name => name.includes('bundle'))
    .map(name => [`files/${name}`, readFileSync(join(looked.work_folder, 'files', name), 'utf8')]))
  if (workflow && looked.arguments) {
    const result = await runWorkflow('toolchain', looked.arguments, fakeAgent(agents, null, calls, mistakes))
    if (mistakes.length) throw mistakes[0]
    const resultFile = join(makeRepo(t, {}), 'output.json')
    writeFileSync(resultFile, JSON.stringify({ result }))
    options.push(resultFile)
  }
  const folder = join(makeRepo(t, {}), 'saved')
  if (save) options.push('--save', folder)
  const report = await quickScript('toolchain.py', ['finish', looked.work_folder, ...options], { cwd })
  return { repo, cwd, looked, seen, copies, bundles, calls, report, folder, findings: save ? readJson(join(folder, 'findings.json')) : null }
}

function seenIn(prompt) {
  const path = prompt.match(/\/\S*\/reviewer-\d+\.json/)?.[0]
  return path ? readJson(path) : null
}

function fakeAgent(answers, inventory, calls, mistakes) {
  return async (prompt, opts = {}) => {
    const [plugin, name] = (opts.agentType ?? '').split(':')
    if (plugin !== PLUGIN || !existsSync(join(ROOT, 'agents', `${name}.md`))) {
      throw new Error(`unknown agent type: ${opts.agentType}`)
    }
    if (JSON.stringify(opts.schema).length > SCHEMA_LIMIT) throw new Error(`schema of ${name} is too large`)
    if (!(name in answers)) throw new Error(`the test has no answer for agent: ${name}`)
    const call = calls.filter(c => c.agent === name).length
    calls.push({ agent: name, label: opts.label, prompt })
    let answer = answers[name]
    try {
      if (typeof answer === 'function') answer = await answer({ prompt, label: opts.label, inventory, share: shareIn(prompt), known: knownIn(prompt), seen: seenIn(prompt), ...requirementsIn(prompt), call })
    } catch (error) {
      // The workflow carries on after a failed agent, so a failed check in an answer would go unnoticed.
      if (error instanceof AssertionError || error instanceof TypeError) mistakes.push(error)
      throw error
    }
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

function requirementsIn(prompt) {
  const files = prompt.match(/\/\S*\/requirements\/[\w-]+\.json/g) ?? []
  return { sections: files.flatMap(path => readJson(path).sections), ids: prompt.match(/on exactly these: ([V\d. ]+)$/m)?.[1].split(' ') ?? [] }
}

function knownIn(prompt) {
  return (prompt.match(/\/\S*\/known\/[\w-]+\.json/g) ?? []).flatMap(path => readJson(path).findings)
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
