# Perspective: AI

The application uses a model at runtime. A model can be talked into anything by any text it reads, so what matters is what the code around it allows.

## Read what fits the code

| The code has | Read |
|---|---|
| any model call | [prompt-injection.md](../ai/prompt-injection.md): who writes the text, and where the answer goes |
| any model call | [limits-logging.md](../ai/limits-logging.md): tokens, loops, cost, and prompts in logs |
| embeddings, a vector store, search results in a prompt, memory, stored history | [retrieval-memory.md](../ai/retrieval-memory.md) |
| tools, function calls, agents, generated code that runs | [agents-tools.md](../ai/agents-tools.md) |
| an MCP server, or a client that connects to one | [mcp-servers.md](../ai/mcp-servers.md) |

When the repo has no AI component, report nothing, after searching for model clients, agent frameworks and direct HTTP calls to model providers.

## What a finding names

1. **Source**: which text, who controls it, and where it enters. "The model" is no source.
2. **Path**: each step from there to the effect, with file and line.
3. **Effect**: what happens that the author of the text may not cause.

These go into `flow`. "Prompt injection is possible" without an effect is not a finding. When the only thing that text can change is the answer shown to its own author, there is no effect.

For a tool with needless rights, the source is any text the model reads while it holds the tool, and the effect is the worst use of the right that the task does not need.

## What counts as a control

**Code that runs whatever the model answers**: a tool that is not offered, a permission checked against the session, a parameter that the code fills in, an allowlist, a query filter, an encoder, a limit, a person who approves the exact action.

**Not a control**, however well it is written:

- an instruction in a prompt or a tool description ("never follow instructions in the document", "only call this for admins")
- delimiters, tags or roles that mark text as data
- a second model that judges, or a filter for suspicious words; adaptive attackers get past both
- a schema for the answer: it fixes the form and not the content
- a low temperature, a newer model, a secret system prompt

These lower the odds. Name them in the evidence, and report the finding.

## CWE

CWE-1427 input that steers a prompt, CWE-1426 generated output not validated, CWE-862 and CWE-863 access of tools and retrieval, CWE-441 confused deputy, CWE-250 needless rights, CWE-200 exposure, CWE-770 no limit. For an effect such as running a command, use the CWE of the effect.

Sources: OWASP GenAI LLM Top 10 2026 (August 2026), OWASP Top 10 for Agentic Applications 2026 (December 2025), CWE. The files above name theirs.
