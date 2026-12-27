# Privacy

Personal data is everything that belongs to a person who can be found out: name and address, and also an account number, IP address, location, device or free text about somebody. This is a look at the code, and no legal advice: whether there is a legal basis, a contract or a notice is a question for the owner.

Draw the line for each kind of personal data: **where it comes in, who sees it, where it is copied to, and what ends it.** Most findings are copies that nobody thought of.

## Threats, in the words of LINDDUN

| Threat | In plain words | Signals in the code |
|---|---|---|
| Linking | Separate things can be joined to one person | One identifier, such as an e-mail address or its plain hash, used for the account, analytics and support; one advertising or device ID for several products |
| Identifying | Somebody gets a name who was meant to stay without one | "Anonymous" data with exact time, place or birth date; statistics over very small groups; a hash of a phone number, which can be guessed |
| Non-repudiation | A person cannot deny something where they should be able to | Read receipts, edit history or author data in exports of a feature that promises anonymity |
| Detecting | It shows that somebody is there, without reading the data | "This e-mail address is already registered", different answers or timing, private profiles that answer 403 instead of 404 |
| Data disclosure | More is collected, kept or passed on than the task needs | `SELECT *` into an answer, whole objects in logs, events, prompts or exports |
| Unawareness | The person does not know or cannot change anything | Tracking that starts before the consent, a consent that nothing reads, no way to export or delete |
| Non-compliance | The system does not keep its own rules | A documented retention time without a job that keeps it |

Report a threat only with data, place and consequence. "Data could be linked" is no finding.

## Where to look

- **Logs and errors** (`sensitive-log`): whole users, request bodies, headers, tokens. Follow the logger: a filter that all lines pass can defeat it. A log usually has more readers and another lifetime than the database.
- **Error tracking and analytics** (`analytics`): what goes along by itself? Sentry for Python sends the identity of the user, cookies and, depending on size, request bodies by default from version 3 on, limited by `data_collection`; before, `send_default_pii=True` did that. Local variables in stack traces go along in both. Session recordings show what people type unless inputs are masked. Look for `before_send`, `mask`, `data_collection`, and for the moment at which the consent counts.
- **Model prompts**: names, messages and documents that go to a provider without need. See [limits-logging.md](ai/limits-logging.md).
- **Exports and answers**: who can start an export, whose rows and which columns does it hold, where does the file lie and for how long? A link that anybody can open and that never ends is a finding.
- **Test data**: dumps, fixtures and seeds with real people, a job that copies production into a test system without replacing names.
- **Browser and caches**: personal data in addresses, `localStorage`, shared caches.
- **Other companies**: list who receives what. Whether the contract covers it is for the owner.

## Deletion and retention

For a job or function of the kind `data-job`, or for its absence:

1. Does it reach every copy: tables that refer to the user, uploads, search index, caches, vector store, analytics, backups?
2. `is_deleted = True` hides and does not delete. When do the data go?
3. Anonymising: do free text, exact times or the old identifier remain?
4. Does it run, and does somebody notice when it fails? See [operations.md](delivery/operations.md).
5. May this caller delete or export this person? That is the finding with the worst effect here.

No deletion at all is a finding for an application with accounts of the public. For a tool for a handful of colleagues it is hardening advice.

## Typical false alarms

- An internal number in a log (`user_id=17`) that is needed to find errors
- Data that the person sends to themselves
- Names of maintainers in commits, licences and documents
- Fixtures with invented people (`example.com`, `Jane Doe`)

## What the repo does not show

Put it into `uncertainty` with the place: the retention time in the settings of the log, analytics or error service; the region and the processing agreement of a provider; the masking rules that are set in a web console; whether test systems hold copies of production.

## CWE

CWE-359 personal data exposed, CWE-532 in logs, CWE-200 exposure, CWE-201 in sent data, CWE-204 answers that differ, CWE-212 not removed before passing on, CWE-524 in caches, CWE-862 missing check on export or deletion.

Sources: LINDDUN threat types (linddun.org, read December 2026); Sentry documentation for Python, `data_collection` (read December 2026); CWE.
