// Helpers for the tests of local probes, which start the real runner in place of the agent.
import { claims, quadraticRegex, reports, rules } from './answers.mjs'
import { assess, makeRepo, quickScript, script } from './harness.mjs'

export const sample = 'quadratic-regex'
export const preflight = async (t, options = []) => JSON.parse(await quickScript('assessment.py',
  ['preflight', makeRepo(t, { sample }), '--output', makeRepo(t, {}), ...options]))
// Not every machine can cut a program off, for example not in many containers. Then only the user can allow probes.
export const isolationOf = t => isolated ??= preflight(t, ['--probes']).then(seen => seen.probes.isolation)
let isolated = null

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
