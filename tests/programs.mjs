// Stand-ins for installed programs, such as scanners and gh, that print recorded output.
import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import { makeRepo, PROGRAMS } from './harness.mjs'

/**
 * Installs stand-ins and returns { env, calls }: `env` puts them on the PATH, `calls()` lists every
 * start as { name, args, cwd, env, files }, with the files that the program saw. `answers` maps a name to
 * { output, code, seconds }: `output` is printed, or written to the file after --report-path, with
 * "{cwd}" replaced; `seconds` lets it hang.
 */
export function install(t, answers) {
  const folder = makeRepo(t, {})
  const log = join(folder, 'calls.txt')
  for (const [name, { output = '', code = 0, seconds = 0 }] of Object.entries(answers)) {
    writeFileSync(join(folder, name), `#!${process.execPath}
const fs = require('fs')
const [args, cwd] = [process.argv.slice(2), process.cwd()]
const files = cwd === '/' ? [] : fs.readdirSync(cwd, { recursive: true }).sort()
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ name: ${JSON.stringify(name)}, args, cwd, env: process.env, files }) + '\\n')
const output = ${JSON.stringify(typeof output === 'string' ? output : JSON.stringify(output))}.replaceAll('{cwd}', cwd)
const report = args.indexOf('--report-path')
if (report >= 0) fs.writeFileSync(args[report + 1], output)
else fs.writeSync(1, output)
if (${code}) fs.writeSync(2, 'something went wrong\\n')
setTimeout(() => process.exit(${code}), ${seconds * 1000})
`)
    chmodSync(join(folder, name), 0o755)
  }
  return {
    env: { PATH: [folder, PROGRAMS].join(delimiter) },
    calls: () => existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').map(line => JSON.parse(line)) : [],
  }
}

// Output in the form that the official documentation of each scanner shows. npm audit was recorded.
export const RECORDED = {
  semgrep: { output: {
    version: '1.99.0',
    results: [{
      check_id: 'python.lang.security.audit.subprocess-shell-true', path: 'app.py',
      start: { line: 4, col: 5, offset: 60 }, end: { line: 4, col: 40, offset: 95 },
      extra: {
        message: "Found 'subprocess' function with shell=True.", severity: 'ERROR', fingerprint: 'requires login', lines: 'requires login',
        metadata: { cwe: ["CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"], confidence: 'LOW' },
      },
    }],
    errors: [], paths: { scanned: ['app.py'] },
  } },
  gitleaks: { output: [{
    RuleID: 'generic-api-key', Description: 'Detected a Generic API Key', StartLine: 2, EndLine: 2, StartColumn: 1, EndColumn: 40,
    Match: 'REDACTED', Secret: 'REDACTED', File: 'settings.py', SymlinkFile: '', Commit: '', Entropy: 4.1, Author: '', Email: '',
    Date: '', Message: '', Tags: [], Fingerprint: 'settings.py:generic-api-key:2',
  }] },
  trivy: { output: {
    SchemaVersion: 2, ArtifactName: '.', ArtifactType: 'filesystem',
    Results: [{ Target: 'package-lock.json', Class: 'lang-pkgs', Type: 'npm', Vulnerabilities: [{
      VulnerabilityID: 'CVE-2021-23337', PkgID: 'lodash@4.17.20', PkgName: 'lodash', InstalledVersion: '4.17.20', FixedVersion: '4.17.21',
      Status: 'fixed', PrimaryURL: 'https://avd.aquasec.com/nvd/cve-2021-23337', Title: 'nodejs-lodash: command injection via template',
      Severity: 'HIGH', CweIDs: ['CWE-94'],
    }] }],
  } },
  'osv-scanner': { code: 1, output: { results: [{
    source: { path: '{cwd}/package-lock.json', type: 'lockfile' },
    packages: [{
      package: { name: 'lodash', version: '4.17.20', ecosystem: 'npm' },
      vulnerabilities: [{ id: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'], summary: 'Command Injection in lodash' }],
      groups: [{ ids: ['GHSA-35jh-r3h4-6jhm'] }],
    }],
  }] } },
  'pip-audit': { code: 1, output: { dependencies: [
    { name: 'flask', version: '0.5', vulns: [{
      id: 'PYSEC-2019-179', fix_versions: ['1.0'], aliases: ['CVE-2019-1010083', 'GHSA-5wv5-4vpf-pj6m'], description: 'Unexpected memory usage.',
    }] },
    { name: 'jinja2', version: '3.0.2', vulns: [] },
  ], fixes: [] } },
  npm: { code: 1, output: { auditReportVersion: 2, vulnerabilities: { lodash: {
    name: 'lodash', severity: 'high', isDirect: true, via: [{
      source: 1106913, name: 'lodash', dependency: 'lodash', title: 'Command Injection in lodash',
      url: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm', severity: 'high', cwe: ['CWE-77', 'CWE-94'],
      cvss: { score: 7.2, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }, range: '<4.17.21',
    }], effects: [], range: '<=4.17.23', nodes: ['node_modules/lodash'], fixAvailable: true,
  } } } },
}
