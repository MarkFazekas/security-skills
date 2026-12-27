# Limits on model use, and prompts in logs

## Limits

A short request can cause a long and expensive answer, and an agent turns one request into many. Requests per minute alone do not bound that. Ask for each way to a model: what is the most that one user can make it spend in a day, and which line stops it?

| Bound | Signals that it exists |
|---|---|
| Who may call | login, or a captcha and a small quota for visitors |
| Length of the input | a check in characters or tokens before the call; size and pages of uploads; number of retrieved chunks; length of the history |
| Length of the answer | `max_tokens`, `max_output_tokens`, `maxOutputTokens`; a budget for reasoning |
| Rounds of an agent | `max_turns`, `maxTurns`, `max_iterations`, `recursion_limit`, `stopWhen: stepCountIs(n)`; a counter in a hand-written `while` loop. Defaults differ between versions, so check the pinned one |
| Fan-out | number of tool calls in a round, sub-agents, items in a batch, retries |
| Time | a timeout for the call and for the whole run; work stops when the client leaves |
| Spending | tokens or cost counted **per user** and compared before the next call |

- `while True:` around a model call that ends only when the model says so is a finding when others write what it reads: a tool result can ask for one more round.
- A limit that the client sends (`max_tokens` or `model` from the request body) bounds nothing without a maximum on the server.
- A budget alert or a limit for the whole account at the provider stops the bill and at the same time the service for everyone. Name it as what is left.
- An endpoint that passes any prompt to the provider with the owner's key is a free model for anyone. Without login that is a finding by itself.
- A key of the provider in browser code or a mobile app has no limits at all: `dangerouslyAllowBrowser: true`, `NEXT_PUBLIC_..._API_KEY`, `VITE_..._KEY`. Short-lived tokens made for the browser are fine.

One missing bound with others in place is small. Report one finding for each way to the model that names all missing bounds, not one for each bound.

## Prompts, answers and traces

Prompts hold what users typed and what was retrieved, so a log of them is a copy of personal data with other readers and another lifetime.

- `logger.info(messages)`, `print(prompt)`, `console.log(completion)`, `verbose=True`, `set_debug(True)`, exceptions that contain the request
- Tracing on by default or by a variable: LangSmith (`LANGSMITH_TRACING`), Langfuse, Phoenix, `OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT`, the tracing of an agent SDK. Tool arguments and results are in there, also keys and tokens
- Sound: identifiers, model, token counts and result only; masking before the export (`mask`, `hide_inputs`); a retention time; the same access rules as for the source
- More personal data in the prompt than the task needs, sent to another company. Whether a contract covers that is not in the repo: put it in `uncertainty`
- The other side: tool calls that change something and leave no record. Without user, tool, arguments without secrets, and result, nobody can find out what an agent did

## Typical false alarms

- A command line tool or job that only its operator runs, with the operator's own key and text
- Limits in a gateway or middleware that all routes pass (`slowapi`, `express-rate-limit`, LiteLLM budgets): check that it covers this route and counts per user
- Prompts logged only in a development setting that production cannot turn on

CWE: CWE-770 no limit, CWE-834 and CWE-835 loops, CWE-798 key in the client, CWE-532 personal data in logs, CWE-359 more personal data than needed, CWE-778 no record.

Sources: OWASP GenAI LLM Top 10 2026, LLM06 Unbounded Consumption and LLM02 Sensitive Information Disclosure (August 2026); OWASP Top 10 for Agentic Applications 2026, ASI08 Cascading Failures (December 2025).
