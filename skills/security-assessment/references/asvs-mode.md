# ASVS mode

Gives a verdict with evidence on every requirement of the OWASP ASVS 5.0 up to a level: pass, fail, partial, manual or not applicable. It runs like a deep-dive, with the same script, workflow, approval, run folder and findings, so read [deep-dive-mode.md](deep-dive-mode.md) and follow its steps with these differences.

It answers "which requirements are met?", and a deep-dive "what is wrong?". Weaknesses that no requirement names are found only by a deep-dive. When the user wants both, run the deep-dive first: its open findings are then rechecked here, keep their IDs, and are linked to the requirements that they break when a verifier finds them again.

## 1. Look

Add `--asvs <level>` after the repo path when the request names a level from 1 to 3. Otherwise add `--asvs` alone: the profile of the repo decides, or else it is 2. Requirements have a level, and each level includes the lower ones.

There are no scanners and no probes in this mode. When the user asked for them, say that a deep-dive has them.

## 2. Ask once

- **Size**, from `size`: the level and where it comes from (`asvs_level_from`), the number of requirements, and that the run takes between `agents_at_least` and `agents_at_most` agents. When the level comes from the profile, say so, because the assessed repo sets that.
- **Where the report goes** and **the repo's own rules**, as in a deep-dive.

## 3. to 5. Prepare, start, write

Give `prepare` the same `--asvs`, with the level if step 1 had one. The workflow is `security-skills:deep-dive` here too; its arguments say that it judges requirements. `finish` also writes `asvs-matrix.csv`.

## 6. Answer

Take every number from the report. Give, in this order: the sentence about compliance as the report has it, the counts of the five verdicts, the failed and partly met requirements with their findings, what somebody has to look up for the `manual` ones, grouped by who can answer it, and how many passes a second agent checked. Then the gaps and the paths of the files.

Never call the application compliant, certified or verified at a level, also when asked to confirm it. While a requirement is failed, partial or manual, say that compliance is not shown and what is outstanding. When none is, say that this assessment left none open, and that nobody tested the running application.

When you quote the text of a requirement, add: "OWASP ASVS 5.0.0, CC BY-SA 4.0".
