// Helpers for the tests of local probes, which start the real runner in place of the agent.
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { claims, quadraticRegex, reports, rules } from './answers.mjs'
import { assess, makeRepo, quickScript, script } from './harness.mjs'

export const sample = 'quadratic-regex'
export const preflight = async (t, options = []) => JSON.parse(await quickScript('assessment.py',
  ['preflight', makeRepo(t, { sample }), '--output', makeRepo(t, {}), ...options]))
// Not every machine can cut a program off, for example not in many containers. Then only the user can allow probes.
export const isolationOf = t => isolated ??= preflight(t, ['--probes']).then(seen => seen.probes.isolation)
let isolated = null

/**
 * What to put in front of a script to run it on a machine that allows namespaces and refuses to set them
 * up, like Ubuntu 24.04: nothing when this machine is one, and otherwise a namespace with a read-only
 * /proc, where the same step fails. null when this machine can do neither.
 */
export async function refusing(t) {
  const { network, problem } = await isolationOf(t)
  if (!network) return /setgroups/.test(problem) ? [] : null
  const unshare = process.env.PATH.split(':').map(folder => join(folder, 'unshare')).find(existsSync)
  const through = [unshare, '--user', '--map-root-user', '--mount', '/bin/sh', '-c', 'PATH=/usr/bin:/bin:/usr/sbin:/sbin mount --rbind /proc /proc && PATH=/usr/bin:/bin:/usr/sbin:/sbin mount -o remount,bind,ro /proc && exec "$@"', 'sh']
  return unshare && spawnSync(through[0], [...through.slice(1), '/bin/sh', '-c', ':']).status === 0 ? through : null
}

export const says = verdict => `print("measured 42")\nprint("PROBE ${verdict}")\n`

/** Runs a script with the command in the prompt of the prober, like that agent does. */
export function runner(prompt) {
  const [, runDir, repo] = prompt.match(/ run "([^"]+)" <ref> --repo "([^"]+)"/)
  return (ref, input, ...options) => JSON.parse(script('probe.py', ['run', runDir, ref, '--repo', repo, '--language', 'python', ...options], { input }))
}
/** A prober that runs `source` for the first finding and reports what the runner recorded, or what `change` makes of it. */
export const probes = (source, change = {}, options = []) => ({ prompt }) => {
  const [{ ref }] = claims(prompt)
  const record = runner(prompt)(ref, source, ...options)
  return { probes: [{ ref, outcome: record.verdict ?? 'inconclusive', probe: record.id, reason: 'The numbers say so.', ...change }] }
}
export const probed = async (t, prober, { found = [quadraticRegex], verdict = 'likely', options, ...more } = {}) => {
  const network = (await isolationOf(t)).network
  return assess(t, {
    ...(more.repo || more.files ? {} : { sample }), ...more, options: ['--probes', ...network ? [] : ['open-network'], ...options ?? []],
    agents: { finder: reports(...found), refuter: rules(verdict, 'Read in the code.'), prober, ...more.agents },
  })
}
