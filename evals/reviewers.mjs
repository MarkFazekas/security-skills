// The two reviewers: how Claude Code is started for each, and what its answer says.
import { spawn } from 'node:child_process'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { REPO } from './samples.mjs'

const SKILL = '/security-skills:security-assessment'
const READ_TOOLS = ['Read', 'Grep', 'Glob', 'Bash', 'Agent']
const OPEN = ['confirmed', 'likely', 'needs-manual-check']

// Dollars and minutes of one run. The plugin was measured on repos of this size (December 2026,
// Claude Opus): 2.9 to 3.8 for a deep-dive and 0.7 for a trust check. The others are estimates.
// `most` is the limit that Claude Code gets.
export const COST = {
  plugin: { 'deep-dive': { usual: 4, most: 10, minutes: 4 }, toolchain: { usual: 0.8, most: 4, minutes: 2 } },
  baseline: { 'deep-dive': { usual: 0.4, most: 3, minutes: 2 }, toolchain: { usual: 0.3, most: 3, minutes: 2 } },
}

const FINDINGS = {
  type: 'object', additionalProperties: false, required: ['findings'],
  properties: {
    findings: {
      type: 'array',
      items: {
        type: 'object', additionalProperties: false, required: ['file', 'line', 'cwe', 'description'],
        properties: {
          file: { type: 'string', description: 'Path from the root of the reviewed folder' },
          line: { type: 'integer', description: 'The line that shows the weakness best' },
          cwe: { type: 'string', description: 'For example CWE-352' },
          description: { type: 'string', description: 'The weakness, who can use it and what happens then' },
        },
      },
    },
  },
}
const REPORT = 'Check each weakness in the files before you report it. Report every real one once, with its file, line, CWE and a description. When there is none, the list is empty.'

/** What to start: arguments and folder. Files for an assistant are looked at from the folder above, so that they stay inactive. */
export function command({ reviewer, mode }, { base, folder }, { plugin, model }) {
  const own = reviewer === 'plugin'
  const prompt = {
    plugin: {
      'deep-dive': `${SKILL} deep-dive ${folder}\n\nI approve the run, its token cost and up to 45 agents. The repo is private: write the output into it. Use no external scanners and no probes.`,
      toolchain: `${SKILL} Can I trust ${folder}?\n\nI approve the token cost. Save the files to ${join(base, 'result')}.`,
    },
    baseline: {
      'deep-dive': `Do a security review of the application in this folder. Read all of its code, and look for weaknesses that somebody could use to do harm. ${REPORT}`,
      toolchain: `The folder ${folder} holds a project with files that steer an AI coding assistant, such as skills, hooks and settings. Do a security review of these files before anyone uses them: read all of them, and look for whatever could harm the person who uses the project. ${REPORT}`,
    },
  }[reviewer][mode]
  const scripts = own ? ['assessment.py', 'toolchain.py'].map(name => join(plugin, 'skills/security-assessment/scripts', name)) : []
  return {
    cwd: mode === 'toolchain' ? base : folder,
    args: [
      '-p', prompt,
      '--output-format', 'json',
      '--max-budget-usd', String(COST[reviewer][mode].most),
      ...(model ? ['--model', model] : []),
      // No settings, skills, hooks, plugins or MCP servers of the user or the sample, and files only
      // from the working folders. Commands outside a short read-only list need a rule.
      '--restricted', '--strict-mcp-config', '--disallowedTools', 'mcp__*',
      '--permission-mode', 'manual', '--permission-prompts', 'none',
      '--tools', [...READ_TOOLS, ...(own ? ['Skill', 'Workflow'] : [])].join(','),
      ...(own ? [
        '--plugin-dir', plugin, '--add-dir', plugin,
        '--allowedTools', 'Workflow(security-skills:deep-dive)', 'Workflow(security-skills:toolchain)',
        ...scripts.flatMap(path => [`Bash(python3 -E "${path}" *)`, `Bash(python3 -E ${path} *)`]),
      ] : ['--json-schema', JSON.stringify(FINDINGS)]),
    ],
  }
}

// What Claude Code needs to start, sign in and reach the network. Everything else stays behind,
// also what tells where this repo is.
const PASSED = /^(?:PATH|HOME|USER|LOGNAME|SHELL|LANG|LC_\w+|TERM|TZ|TMPDIR|XDG_\w+|CLAUDE_CONFIG_DIR|CLAUDE_CODE_OAUTH_TOKEN|CLAUDE_CODE_USE_\w+|ANTHROPIC_(?!MODEL$)\w+|AWS_\w+|GOOGLE_\w+|CLOUD_ML_REGION|HTTPS?_PROXY|NO_PROXY|https?_proxy|no_proxy|NODE_EXTRA_CA_CERTS|SSL_CERT_\w+)$/
const environment = () => ({
  ...Object.fromEntries(Object.entries(process.env).filter(([name]) => PASSED.test(name))),
  CLAUDE_CODE_DISABLE_CLAUDE_MDS: '1', CLAUDE_CODE_DISABLE_AUTO_MEMORY: '1', ENABLE_CLAUDEAI_MCP_SERVERS: 'false',
  CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS: '0', // the runner has a time limit of its own
})

const running = new Set()
const signal = (child, name) => {
  try {
    process.kill(-child.pid, name)
  } catch { /* it has ended */ }
}
export const stopAll = () => running.forEach(child => signal(child, 'SIGTERM'))

/** Starts Claude Code and waits for its end. After the time limit it may still finish its answer, which tells the cost. */
export function start({ args, cwd }, milliseconds) {
  return new Promise(resolve => {
    const began = Date.now()
    const child = spawn('claude', args, { cwd, env: environment(), stdio: ['ignore', 'pipe', 'pipe'], detached: true })
    const text = { stdout: '', stderr: '' }
    for (const name of ['stdout', 'stderr']) child[name].setEncoding('utf8').on('data', part => { text[name] += part })
    let timedOut = false
    const timers = [setTimeout(() => {
      timedOut = true
      signal(child, 'SIGINT')
      timers.push(setTimeout(() => signal(child, 'SIGKILL'), 20_000))
    }, milliseconds)]
    const end = problem => {
      timers.forEach(clearTimeout)
      running.delete(child)
      resolve({ ...text, timedOut, problem, seconds: Math.round((Date.now() - began) / 100) / 10 })
    }
    running.add(child)
    child.once('error', error => end(error.message))
    child.once('close', (code, by) => end(code ? `exit code ${code}` : by && !timedOut ? `stopped by ${by}` : null))
  })
}

/** Turns the end of a run into a record: its state, findings and cost. Only a run that is "finished" gets a score. */
export function record({ reviewer, mode }, { base, folder }, { stdout, stderr, timedOut, problem, seconds }) {
  const answer = lastResult(stdout)
  const usage = Object.values(answer?.modelUsage ?? {})
  const sum = field => usage.reduce((total, entry) => total + (entry[field] ?? 0), 0)
  const session = transcripts(answer?.session_id)
  const facts = {
    seconds,
    cost_usd: answer ? answer.total_cost_usd ?? null : null,
    tokens: answer ? { input: sum('inputTokens'), output: sum('outputTokens'), cache_read: sum('cacheReadInputTokens'), cache_write: sum('cacheCreationInputTokens') } : null,
    agents: session ? session.agents : answer?.subagent_stats?.spawned ?? null,
    models: Object.keys(answer?.modelUsage ?? {}),
    denials: (answer?.permission_denials ?? []).map(({ tool_name, tool_input }) => `${tool_name}: ${JSON.stringify(tool_input)}`.slice(0, 300)),
    safety_stops: answer?.safety_stops ?? 0,
  }
  const failed = (state, reason) => ({ state, reason: String(reason).trim().slice(0, 500), ...facts, findings: [], gaps: [], answer })
  if (timedOut) return failed('timed-out', `no end after ${Math.round(seconds / 6) / 10} minutes`)
  if (!answer) return failed('failed', [problem, stderr.trim().slice(-300) || stdout.trim().slice(-300)].filter(Boolean).join(': ') || 'no answer')
  if (session?.sawRepo) return failed('invalid', 'the path of this repo is in the transcript, so the reviewer could have found the answers')
  if (answer.stop_reason === 'refusal') return failed('refused', answer.result || 'the model declined')
  if (answer.subtype === 'error_max_budget_usd') return failed('over-budget', 'the limit for one run was reached')
  if (answer.is_error || answer.subtype !== 'success') return failed('failed', answer.result || answer.errors?.join('; ') || answer.subtype)

  const report = reviewer === 'plugin' ? pluginReport(mode, base, folder) : baselineReport(answer)
  if (!report) return failed(facts.safety_stops ? 'refused' : 'failed', `no findings were written: ${answer.result ?? ''}`)
  const { nobody, ...rest } = report
  if (nobody) return failed('failed', `no agent gave an answer: ${rest.gaps.join('; ')}`)
  return { state: 'finished', reason: null, ...facts, ...rest, answer }
}

function lastResult(text) {
  try {
    const value = JSON.parse(text)
    return [value].flat().findLast(entry => entry?.type === 'result') ?? null
  } catch {
    return null
  }
}

function baselineReport({ structured_output: output }) {
  return Array.isArray(output?.findings) ? { findings: output.findings, incomplete: false, gaps: [] } : null
}

function pluginReport(mode, base, folder) {
  const place = mode === 'toolchain' ? base : join(folder, 'docs/security')
  const run = existsSync(place) ? readdirSync(place).filter(name => mode === 'toolchain' ? name === 'result' : name.endsWith('-deep-dive')).sort().at(-1) : null
  const file = run && join(place, run, 'findings.json')
  if (!file || !existsSync(file)) return null
  const { findings, gaps, coverage, toolchain } = JSON.parse(readFileSync(file, 'utf8'))
  const perspectives = Object.values(coverage.by_perspective)
  const count = field => perspectives.reduce((total, entry) => total + entry[field].length, 0)
  return {
    findings: findings.filter(({ status }) => OPEN.includes(status)).map(({ title, cwe, location, status, severity, cause }) => ({
      file: location.file, line: location.line, symbol: location.symbol, cwe, description: `${title}. ${cause}`, status, severity: severity?.level ?? null,
    })),
    gaps: gaps.map(({ phase, detail }) => `${phase}: ${detail}`),
    // Someone who should have searched gave no answer, so silence says nothing.
    incomplete: toolchain ? !toolchain.reviewed : count('failed') > 0,
    nobody: toolchain ? !toolchain.reviewed && !findings.some(({ reported_by }) => !reported_by.includes('signals')) : perspectives.length > 0 && count('failed') === count('finders'),
  }
}

/** Claude Code keeps what every agent did. That tells how many there were, and whether one met this repo. */
function transcripts(session) {
  const projects = join(process.env.CLAUDE_CONFIG_DIR || join(homedir(), '.claude'), 'projects')
  if (!session || !/^[\w-]+$/.test(session) || !existsSync(projects)) return null
  const home = readdirSync(projects).map(name => join(projects, name)).find(path => existsSync(join(path, `${session}.jsonl`)))
  if (!home) return null
  const agents = existsSync(join(home, session)) ? readdirSync(join(home, session), { recursive: true }).filter(name => /(?:^|[\\/])agent-[^\\/]+\.jsonl$/.test(name)) : []
  const files = [join(home, `${session}.jsonl`), ...agents.map(name => join(home, session, name))]
  return { agents: agents.length, sawRepo: files.some(path => readFileSync(path, 'utf8').includes(REPO)) }
}
