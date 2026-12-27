# Security Skills

Organization-independent security skills for Claude Code: finding weaknesses in code, and later relating them to risk and compliance.

## Language

### AI security

**AI application risk**:
A weakness in software that uses a model at runtime, such as an LLM feature, agent, MCP server or RAG pipeline.
_Avoid_: AI risk (alone), LLM bug

**AI-generated code risk**:
A weakness typical of code written by an AI assistant, whether or not the software itself uses AI.
_Avoid_: Vibe-coding risk

**AI toolchain risk**:
A weakness in the files that steer a developer's AI assistant, such as skills, hooks, MCP configuration and instruction files.
_Avoid_: Agent config issue, prompt file risk

**Trust check**:
The look at files that steer an AI assistant before anyone uses them; it ends in a verdict that code derives from the findings.
_Avoid_: Toolchain scan, safety score

**Signal**:
A place in such a file that a pattern found suspicious, which an agent has to judge.
_Avoid_: Finding, alert, hit

### Measurement

**Eval set**:
The collection of vulnerable samples and safe twins used to compare reviewers.
_Avoid_: Benchmark, test suite

**Vulnerable sample**:
A small piece of code with a deliberately planted, documented weakness.
_Avoid_: Exploit, vulnerable app

**Safe twin**:
The counterpart of a vulnerable sample in which the weakness is properly prevented; reporting that weakness in it is a false alarm.
_Avoid_: Negative case, fixed version

**Baseline**:
Claude without this plugin, given one plain request for a security review of the same samples.
_Avoid_: Control group, reference run

**Eval decision**:
What a person decided about a reported finding that code could not match with the answers.
_Avoid_: Manual label, override

### Running an assessment

**Review**:
A look at one target, such as a pull request or an endpoint, answered in the conversation without other agents.
_Avoid_: Quick scan, mini assessment

**Target**:
What a review is about: a pull request, a branch, uncommitted changes, a commit, or named files.
_Avoid_: Scope (alone), diff

**Finder**:
An agent that searches for weaknesses from one perspective, without seeing known findings.
_Avoid_: Scanner, reviewer

**Perspective**:
The kind of weakness a finder looks for, such as authorization or resource exhaustion.
_Avoid_: Category, dimension

**Share**:
The part of the inventory that one finder has to check.
_Avoid_: Chunk, batch

**Gap search**:
A further round of finders over inventory items that nobody checked.
_Avoid_: Retry, second pass

**Requirement matrix**:
One row with a verdict and its evidence for every ASVS requirement at the chosen level.
_Avoid_: Checklist, compliance report

**Verifier**:
An agent that judges a share of the ASVS requirements in the code.
_Avoid_: Auditor, finder

**Second check**:
An independent attempt to prove passes and exclusions in the requirement matrix wrong, on a sample.
_Avoid_: Refutation (of a finding), audit

**Refutation**:
An independent attempt to prove a reported weakness wrong before it reaches the report.
_Avoid_: Voting, double check

**Group**:
Findings that share a root cause or that one change fixes, shown together in the report.
_Avoid_: Cluster, merge, duplicate

**Lead finding**:
The worst finding of a group, which stands for it in the report.
_Avoid_: Parent, main finding

**Hardening advice**:
A finding whose effect depends on a fact the repo does not show, without a concrete path to damage.
_Avoid_: Best practice, false positive

**Known finding**:
A weakness recorded in an earlier assessment whose current state is rechecked.
_Avoid_: Old finding, baseline

**Accepted decision**:
A weakness the project's owner has deliberately accepted and recorded; it stays visible in the report.
_Avoid_: Ignored finding, suppression

**Organization profile**:
Settings that the assessed repo keeps for its own assessments, such as fix deadlines, excluded paths and documents with decisions.
_Avoid_: Config, policy

**Probe**:
A local, opt-in run of code on a disposable copy to prove or disprove a weakness.
_Avoid_: Exploit, pentest

**Scanner lead**:
What an external scanner reported about the repo, which a finder checks in the code like an inventory item.
_Avoid_: Scanner finding, alert, result

**Preflight**:
The look at a repo before an assessment, from which the user decides: its size, which external scanners are installed or would help, and who could read a report in the repo.
_Avoid_: Setup, tool check
