#!/usr/bin/env node
// Measures how well a reviewer finds planted weaknesses, with a real model. Starts only by hand.
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { command, COST, record, start, stopAll } from './reviewers.mjs'
import { answers, copyPlugin, HERE, makeWorkspace, pluginDigest, sampleDigest, SIDES } from './samples.mjs'
import { markdown, score } from './score.mjs'

const USAGE = `Usage:
  node evals/run.mjs [options]             shows what would run and what it costs
  node evals/run.mjs [options] --approve   runs it, or goes on with it
  node evals/run.mjs score [--name NAME]   scores the stored runs again, without a model
  node evals/run.mjs decide ID match|other "WHY"
                                           records whether a finding is the planted weakness

Options:
  --samples a,b       which pairs (default: all). ${answers.samples.map(({ id }) => id).join(', ')}
  --reviewers a,b     plugin, baseline (default: both)
  --repeat N          runs of each reviewer on each side of a pair (default: 1)
  --jobs N            runs at the same time (default: 3)
  --model NAME        model of both reviewers (default: that of Claude Code)
  --cap DOLLARS       starts nothing that could pass this sum (default: 120)
  --timeout MINUTES   for one run (default: 45)
  --name NAME         folder of the results; the same name goes on with them (default: pilot)
  --results FOLDER    where these folders are (default: evals/results)
  --retry             runs again what failed, was refused or was stopped
  --approve           starts it`

class Mistake extends Error {}

function read() {
  const option = (type, value) => ({ type, ...(value === undefined ? {} : { default: value }) })
  let parsed
  try {
    parsed = parseArgs({
      allowPositionals: true,
      options: {
        samples: option('string'), reviewers: option('string', 'plugin,baseline'), repeat: option('string', '1'), jobs: option('string', '3'), model: option('string'),
        cap: option('string', '120'), timeout: option('string', '45'), name: option('string', 'pilot'), results: option('string', join(HERE, 'results')),
        retry: option('boolean', false), approve: option('boolean', false), help: option('boolean', false),
      },
    })
  } catch (error) {
    throw new Mistake(error.message)
  }
  const { values: options, positionals } = parsed
  const numeric = (name, whole) => {
    const value = Number(options[name])
    if (!(value > 0) || whole && !Number.isInteger(value)) throw new Mistake(`--${name} needs a ${whole ? 'whole ' : ''}number above 0`)
    return value
  }
  const chosen = (name, known) => {
    const given = options[name] === undefined ? known : options[name].split(',').map(entry => entry.trim())
    const wrong = given.find(entry => !known.includes(entry))
    if (wrong !== undefined) throw new Mistake(`--${name} does not know "${wrong}". It knows ${known.join(', ')}`)
    return known.filter(entry => given.includes(entry))
  }
  if (!/^[\w.-]+$/.test(options.name) || /^\.+$/.test(options.name)) throw new Mistake('--name can hold letters, digits, dots, dashes and underscores')
  const results = resolve(options.results)
  return {
    ...options, positionals, results, folder: join(results, options.name),
    samples: chosen('samples', answers.samples.map(({ id }) => id)), reviewers: chosen('reviewers', ['plugin', 'baseline']),
    repeat: numeric('repeat', true), jobs: numeric('jobs', true), cap: numeric('cap'), timeout: numeric('timeout'),
  }
}

const readJson = path => JSON.parse(readFileSync(path, 'utf8'))
/** Replaces a file in one step, so that an interruption leaves no half of it. */
function write(path, content) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(`${path}.new`, typeof content === 'string' ? content : `${JSON.stringify(content, null, 2)}\n`)
  renameSync(`${path}.new`, path)
}
const runFile = (options, id) => join(options.folder, 'runs', `${id}.json`)
const stored = options => existsSync(join(options.folder, 'runs'))
  ? readdirSync(join(options.folder, 'runs')).filter(name => name.endsWith('.json')).sort().map(name => readJson(join(options.folder, 'runs', name))) : []
const decisions = options => existsSync(join(options.results, 'decisions.json')) ? readJson(join(options.results, 'decisions.json')) : {}

/** Every run that the options ask for. Both sides and both reviewers of a pair stay together, in case the cap ends it. */
function plan(options) {
  const runs = []
  for (let repetition = 1; repetition <= options.repeat; repetition++) {
    for (const sample of answers.samples.filter(({ id }) => options.samples.includes(id))) {
      for (const side of SIDES) {
        for (const reviewer of options.reviewers) runs.push({ id: `${sample.id}-${side}-${reviewer}-${repetition}`, sample: sample.id, side, reviewer, repetition, mode: sample.mode })
      }
    }
  }
  return runs
}

const inputs = (() => {
  let plugin
  return ({ sample, side, reviewer }, model) => ({
    sample: sampleDigest(answers.samples.find(({ id }) => id === sample), side), model: model ?? null, ...(reviewer === 'plugin' ? { plugin: plugin ??= pluginDigest() } : {}),
  })
})()

/** What is left to do. Results of another plugin, sample or model do not mix with these. */
function remaining(runs, before, options) {
  const known = new Map(before.map(run => [run.id, run]))
  return runs.filter(run => {
    const old = known.get(run.id)
    if (!old) return true
    if (JSON.stringify(old.inputs) !== JSON.stringify(inputs(run, options.model))) {
      throw new Mistake(`${options.folder} holds results of another version of the plugin, the samples or the model. Choose another --name`)
    }
    return old.state === 'started' || options.retry && old.state !== 'finished'
  })
}

const dollars = value => `$${value.toFixed(2)}`
const costOf = run => COST[run.reviewer][run.mode]
/** What a stored run can have cost. An interrupted one told nothing, so its limit counts. */
const spentOn = run => (run.earlier_usd ?? 0) + (run.cost_usd ?? costOf(run).most)
const total = (runs, value) => runs.reduce((sum, run) => sum + value(run), 0)

function describe(runs, todo, before, options) {
  const usual = total(todo, run => costOf(run).usual)
  const lines = [
    `${options.samples.length} of ${answers.samples.length} pairs, ${options.reviewers.join(' and ')}, ${options.repeat} time${options.repeat > 1 ? 's' : ''}: ${runs.length} runs, ${runs.length - todo.length} of them done, ${todo.length} to start`,
    ...options.reviewers.map(reviewer => {
      const own = todo.filter(run => run.reviewer === reviewer)
      return `  ${reviewer}: ${own.length} runs, about ${dollars(total(own, run => costOf(run).usual))}, at most ${dollars(total(own, run => costOf(run).most))}`
    }),
    `Expected: about ${dollars(usual)} and ${Math.ceil(total(todo, run => costOf(run).minutes) / options.jobs)} minutes, ${options.jobs} at a time, with ${options.model ?? 'the default model of Claude Code'}`,
    `Cap: ${dollars(options.cap)}, ${dollars(total(before, spentOn))} of it spent before. A run starts only when its own limit still fits`,
    `Results: ${options.folder}`,
  ]
  if (usual + total(before, spentOn) > options.cap) lines.push('The cap is below the expected cost, so not everything will run. Raise it with --cap')
  return lines.join('\n')
}

async function review(run, options, plugin, earlier) {
  const sample = answers.samples.find(({ id }) => id === run.sample)
  const kept = { ...run, inputs: inputs(run, options.model), ...(earlier ? { earlier_usd: spentOn(earlier) } : {}) }
  write(runFile(options, run.id), { ...kept, state: 'started' })
  const workspace = makeWorkspace(sample, run.side)
  try {
    const end = await start(command(run, workspace, { plugin, model: options.model }), options.timeout * 60_000)
    if (interrupted) return null
    const result = { ...kept, ...record(run, workspace, end) }
    write(runFile(options, run.id), result)
    return result
  } finally {
    rmSync(workspace.base, { recursive: true, force: true })
  }
}

let interrupted = false

async function runAll(todo, before, options) {
  const plugin = copyPlugin()
  const known = new Map(before.map(run => [run.id, run]))
  const waiting = [...todo], active = new Map()
  let spent = total(before, spentOn), failures = 0, stopped = null
  const stop = name => {
    interrupted = true
    stopAll()
    process.exitCode = name === 'SIGINT' ? 130 : 143
  }
  process.once('SIGINT', stop).once('SIGTERM', stop)
  try {
    while ((waiting.length || active.size) && !interrupted) {
      while (waiting.length && active.size < options.jobs && !stopped) {
        const [run] = waiting
        if (spent + total([...active.keys()], entry => costOf(entry).most) + costOf(run).most > options.cap) break
        waiting.shift()
        active.set(run, review(run, options, plugin, known.get(run.id)).then(result => ({ run, result })))
      }
      if (!active.size) {
        stopped ??= `the cap of ${dollars(options.cap)} leaves no room for the next run`
        break
      }
      const { run, result } = await Promise.race(active.values())
      active.delete(run)
      if (!result) continue
      spent += result.cost_usd ?? costOf(run).most
      failures = result.state === 'failed' ? failures + 1 : 0
      console.log(`${run.id}: ${result.state}${result.reason ? ` (${result.reason.replace(/\s+/g, ' ').slice(0, 200)})` : ''}, ${dollars(result.cost_usd ?? 0)}, ${Math.round(result.seconds / 6) / 10} min; ${dollars(spent)} so far, ${waiting.length + active.size} left`)
      if (failures === 3) stopped = 'three runs in a row failed'
    }
  } finally {
    await Promise.allSettled(active.values())
    rmSync(dirname(plugin), { recursive: true, force: true })
  }
  if (interrupted) console.log('Interrupted. The same command goes on with the rest.')
  else if (stopped) {
    console.log(`Stopped: ${stopped}. ${waiting.length} runs did not start.`)
    process.exitCode = 3
  }
}

function publish(options) {
  const runs = stored(options).filter(run => run.state !== 'started')
  if (!runs.length) throw new Mistake(`${options.folder} holds no results`)
  const result = { format: 'security-assessment/eval', version: 1, created: new Date().toISOString().slice(0, 19) + 'Z', ...score(runs, decisions(options)) }
  write(join(options.folder, 'results.json'), result)
  write(join(options.folder, 'results.md'), markdown(result))
  console.log(`\n${markdown(result)}\n${join(options.folder, 'results.json')}`)
}

function decide(options) {
  const [, id, verdict, note] = options.positionals
  if (!/^[0-9a-f]{8}$/.test(id ?? '') || !['match', 'other'].includes(verdict) || !note) throw new Mistake('decide needs an ID from the results, "match" or "other", and why')
  const finding = existsSync(join(options.folder, 'results.json'))
    ? ['to_decide', 'false_alarms'].flatMap(list => readJson(join(options.folder, 'results.json'))[list]).find(entry => entry.id === id) : null
  const all = decisions(options)
  if (!finding && !all[id]) throw new Mistake(`${id} is not in the results of ${options.name}`)
  const { sample, side, file, line, cwe, description } = finding ?? all[id]
  write(join(options.results, 'decisions.json'), { ...all, [id]: { verdict, note, sample, side, file, line, cwe, description } })
  publish(options)
}

async function main() {
  const options = read()
  const [task = 'run', ...rest] = options.positionals
  if (options.help) return console.log(USAGE)
  if (task === 'score') return publish(options)
  if (task === 'decide') return decide(options)
  if (task !== 'run' || rest.length) throw new Mistake(`"${options.positionals.join(' ')}" is no command`)
  const runs = plan(options), before = stored(options)
  const todo = remaining(runs, before, options)
  console.log(describe(runs, todo, before, options))
  if (!options.approve) return console.log('\nNothing was started. Add --approve to start it.')
  if (process.env.CI) throw new Mistake('this spends money and does not run in CI')
  try {
    console.log(`Claude Code ${execFileSync('claude', ['--version'], { encoding: 'utf8' }).trim()}\n`)
  } catch {
    throw new Mistake('the command "claude" does not start')
  }
  if (todo.length) await runAll(todo, before, options)
  if (stored(options).some(run => run.state !== 'started')) publish(options)
}

try {
  await main()
} catch (error) {
  if (!(error instanceof Mistake)) throw error
  console.error(`run.mjs: ${error.message}`)
  process.exitCode = 2
}
