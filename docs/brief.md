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

## Open questions

- What does "substantially deeper" mean in a testable way? Candidate: an eval set of deliberately vulnerable code with known findings.
- Which languages and frameworks come first?
- Which active tests may the skill run, and against what targets?
- Where does the organization profile live, and how do projects override it?
- License of this repo, and will it ever be shared or published?
