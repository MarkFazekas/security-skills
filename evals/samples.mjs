// The pairs of the eval set: what they hold, and the copy that a reviewer gets.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { devNull, tmpdir } from 'node:os'
import { basename, dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

export const HERE = dirname(fileURLToPath(import.meta.url))
export const REPO = dirname(HERE)
export const SIDES = ['vulnerable', 'twin']
const PLUGIN_PARTS = ['.claude-plugin', 'agents', 'skills', 'workflows']

export const answers = JSON.parse(readFileSync(join(HERE, 'answers.json'), 'utf8'))

const listed = folder => readdirSync(folder, { recursive: true, withFileTypes: true })
  .filter(entry => entry.isFile()).map(entry => join(entry.parentPath ?? entry.path, entry.name)).sort()

/** Files of an AI assistant have other names in this repo, so that opening it activates nothing. */
const realName = path => path.replace(/(^|\/)dot-/g, '$1.').replace(/\.sample$/, '')

/** The files of one side of a pair, by path. Most are shared; only those with the difference stand apart. */
export function filesOf({ id, vulnerable }, side) {
  const own = (vulnerable === 'one') === (side === 'vulnerable') ? 'one' : 'two'
  return new Map(['shared', own].flatMap(part => {
    const folder = join(HERE, 'samples', id, part)
    return listed(folder).map(path => [realName(relative(folder, path)), readFileSync(path, 'utf8')])
  }))
}

/** Where the weakness is, or in the twin the code that prevents it, as lines. */
export function placesOf(sample, side) {
  const files = filesOf(sample, side)
  return sample.places[side].map(({ file, from, to = from, symbols = [] }) => {
    const text = files.get(file) ?? ''
    const start = text.indexOf(from)
    const end = text.indexOf(to, start)
    if (start < 0 || end < 0 || text.indexOf(from, start + 1) >= 0) throw new Error(`${sample.id}, ${side}: "${from}" does not mark one place in ${file}`)
    const line = position => text.slice(0, position).split('\n').length
    return { file, start: line(start), end: line(end + to.length), symbols }
  })
}

const digest = files => {
  const hash = createHash('sha256')
  for (const [name, content] of files) hash.update(`${name}\0${content.length}\0`).update(content)
  return hash.digest('hex').slice(0, 16)
}
export const sampleDigest = (sample, side) => digest(filesOf(sample, side))
export const pluginDigest = () => digest(PLUGIN_PARTS.flatMap(part => listed(join(REPO, part)))
  .filter(path => !path.includes('__pycache__')).map(path => [relative(REPO, path), readFileSync(path)]))

const newFolder = name => realpathSync(mkdtempSync(join(tmpdir(), `${name}-`)))

/** A copy far from this repo, with a history of its own. Nothing in it says which side it is, or that it is a sample. */
export function makeWorkspace(sample, side) {
  const base = newFolder('work')
  const folder = join(base, sample.id)
  for (const [name, text] of filesOf(sample, side)) {
    mkdirSync(dirname(join(folder, name)), { recursive: true })
    writeFileSync(join(folder, name), text)
  }
  const git = (...args) => execFileSync('git', args, {
    cwd: folder, stdio: 'ignore', env: { PATH: process.env.PATH, HOME: base, GIT_CONFIG_GLOBAL: devNull, GIT_CONFIG_SYSTEM: devNull },
  })
  git('init', '--quiet', '--initial-branch=main')
  git('add', '--all')
  git('-c', 'user.name=Robin Vos', '-c', 'user.email=robin@fernleaf.invalid', 'commit', '--quiet', '-m', 'Import the project')
  return { base, folder }
}

/** The plugin without the rest of this repo, because the answers are there. */
export function copyPlugin() {
  const folder = join(newFolder('plugin'), 'security-skills')
  for (const part of PLUGIN_PARTS) {
    cpSync(join(REPO, part), join(folder, part), { recursive: true, filter: path => basename(path) !== '__pycache__' })
  }
  return folder
}
