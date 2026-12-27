# Design brief

Starting point for the design interview. Decisions here were agreed with the owner on 2026-12-27.

## Decisions

- Built from scratch and organization-independent: no company names, internal policy text or internal scenarios.
- One repo, one plugin, two separate skills:
  - `security-assessment` (primary): code and application security.
  - `compliance-risk` (secondary): risk register and light gap analysis.
- Code security is the focus and should go substantially deeper than a typical ASVS review plus pentest-style checklist.
- AI security is a first-class part of code security, not an appendix.
- Compliance stays small in the first version and is built to be extended: one file per framework, added when needed.
- A replaceable organization profile with neutral defaults holds the risk matrix, SLAs and escalation path. The skill suggests values and applicable frameworks from it.

## Proposed scope: security-assessment

- Modes: scoped review (PR, endpoint, feature), full ASVS 5.0 verification, deep dive (threat model, attack chains, safe validation).
- Topics: web, API, mobile (MASVS), CI/CD and supply chain (SLSA), cloud and IaC, privacy threats (LINDDUN).
- AI security: LLM features, agents, MCP servers and tools, RAG, AI-generated code.
- Optional tool support: Semgrep, Trivy, Gitleaks. The skill must also work without them.
- One finding model: stable IDs, evidence rules, severity, confidence, optional CVSS 4.0.
- Machine-readable findings file that `compliance-risk` can consume as evidence.

## Proposed scope: compliance-risk

- Risk register with consequence x likelihood scoring, based on open sources such as NIST SP 800-30.
- Which frameworks ship first is open. Candidates: GDPR, NIS2, ISO 27001.
- Output is a gap analysis, not legal advice or certification.

## Constraints

- OWASP ASVS data is CC BY-SA 4.0: keep attribution and the license notice with it.
- ISO standard text is copyrighted: use control identifiers and our own summaries only.
- Verify legal applicability and deadlines against official sources before writing them down.

## Agreed in interview round 1

- Audience: the owner's own and work projects first. The repo stays private with no license file for now, and free of company content so sharing stays possible.
- Depth is measured with an eval set (ADR 0002), built before or together with the skill. Start with a small pilot to check that it runs smoothly and what it costs in tokens.
- AI security covers AI application risk (deepest), AI-generated code risk (part of every review) and AI toolchain risk. Model training and model theft are out of scope.
- Detailed guidance first for Python (FastAPI, Django, Flask), TypeScript (Node, Next.js, React), GitHub Actions and Docker. Other languages get general rules; Java and .NET can follow as separate files.
- The skill reports and recommends, it does not fix (ADR 0001).
- Preflight: before starting, check which scanners are installed and suggest useful ones for the project. Never install anything unasked, and verify scanner results in the code before reporting them.
- First release is `security-assessment` only. The findings file format is fixed now so `compliance-risk` can build on it later.

## Agreed in interview rounds 2 and 3

Goal: one command replaces the manual practice of running three security skills three times each and merging nine reports.

- Modes in one skill: `review` (default; PR, endpoint, feature), `deep-dive` (whole application), `asvs` (verdict per requirement), `toolchain` (skills, hooks, MCP configuration of a repo).
- First release topics: web, API, AI, CI/CD and supply chain, Docker, basic privacy (LINDDUN). Mobile and detailed cloud/IaC come later.
- Full assessment flow: preflight and approval, map, 6-8 finders with different perspectives, refutation by separate agents, gap search with at most two extra rounds, one report. Finders work from an itemised inventory (every regex, parser, endpoint) and record what they checked.
- A finding reported by one finder only is verified, never outvoted (ADR 0003).
- Memory: known findings live in a file the finders do not see; open ones are rechecked at the end (ADR 0004).
- Finding status: confirmed, likely, needs manual check. Severity Critical to Info with a short reason, set by a single agent using fixed rules; confidence is separate; CVSS 4.0 only on request.
- Local probes are opt-in and run on a disposable copy. Network access is allowed, but production and third-party systems are never tested. If a safeguard blocks a probe, the assessment continues statically and says so.
- A narrow operations and delivery perspective covers alerting, backups, review rules and releases, without a scored risk register.
- Output: one report, one JSON findings file, and the ASVS matrix for a full assessment, in the assessed repo's `docs/security/`. `review` answers in the conversation. Ask first when the repo is public.
- Organization profile: neutral defaults, overridable per repo (fix deadlines, data types, ASVS level), with pointers to documents that record deliberate decisions. Accepted decisions stay visible in their own section.
- Measurement: a pilot of 12 pairs of vulnerable samples and safe twins (6 AI application, 4 classic, 2 toolchain), plus a real project with five earlier assessment rounds. That project and its results stay local and never enter this repo.
- We run our own finders and do not depend on Anthropic's `claude-security` plugin. One run of it on the real project serves only as a comparison. Its text and code are not copied here.

- Structure: a skill as the entry point (preflight, questions, approval, report), a plugin workflow as the engine for large assessments, and our own read-only agents. The small `review` mode needs no workflow. The workflow script is written from scratch.

## Proposed engine design (not yet confirmed)

| Phase | Work | Agents |
|---|---|---|
| 0 Inventory | Script run by the skill before the workflow: every regex, parser, endpoint, CI workflow, model call, hook | 0 |
| 1 Map | Permissions, data flows, trust boundaries | 1 |
| 2 Find | One finder per perspective, two for three of them, each with its share of the inventory | 10 |
| 3 Merge | Code: same place and same kind of weakness | 0 |
| 4 Refute | In batches, not one agent per finding | 3-7 |
| 5 Gaps | Unchecked inventory items, at most two rounds | 1-6 |
| 6 Known findings | Recheck open items from earlier assessments | 0-2 |
| 7 Severity | One agent, fixed rules | 1 |

Perspectives: authorization and sessions; injection, SSRF and files; resource exhaustion; secrets, crypto and personal data; AI (prompt injection, RAG, tool permissions, MCP); CI/CD, supply chain, Docker and AI toolchain; business logic and operations.

A second, independent finder covers authorization, resource exhaustion and AI, where a miss costs most.

Rules in code: a missing refutation verdict means unverified, not refuted; unchecked inventory items are listed in the report; a finding reported once still goes to refutation.

## Open questions

- Which finder perspectives, and which parts deserve a second independent finder?
