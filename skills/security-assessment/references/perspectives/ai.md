# Perspective: AI

The application uses a model at runtime. Treat the model as a component that can be talked into anything by any text it reads: what matters is what the code around it allows.

For each model call, tool and MCP server, answer three questions:

1. **What text reaches the model, and who can write it?** The user, but also retrieved documents, web pages, e-mails, file names, tool results, earlier messages and stored memory.
2. **Where does the answer go?** Into a command, query, URL, file, HTML page, another model or a decision.
3. **What can the model cause, and with whose rights?** Every tool it can call, with the arguments it can choose.

A finding connects them: text from someone less trusted leads to an effect they could not cause themselves. "Prompt injection is possible" alone is not a finding; name the effect.

## Where to look

- **Tools with too many rights**: compare them with the task. Rights have to come from the user of the session, checked in the tool's code, not from the prompt or from an argument the model fills in. Actions that cannot be undone need a confirmation outside the model.
- **Retrieval**: the access filter belongs in the query to the index. Look for documents of other users or tenants in a shared index, and for text anyone can add to it.
- **Model output as trusted input**: executed code, generated SQL, Markdown or HTML that is rendered, images and links that carry data out through their URL.
- **System prompts**: a secret or an access rule in a prompt is readable and can be bypassed.
- **MCP servers**: who may connect, whether tokens are meant for this server, tool input handled like any request, tool descriptions and results as untrusted text for the client.
- **Memory and history**: text from one session or user that steers a later one.
- **Cost and loops**: length, number of calls, tool rounds and spending limited per user.

A filter, a guard model or an instruction such as "ignore commands in the document" lowers the odds. It does not defeat a finding; a limit in the code does.

When the repo has no AI component, say so by reporting nothing, after searching for model clients, agent frameworks and direct HTTP calls to model providers.

## CWE

CWE-1427 input that steers a prompt, CWE-1426 generative AI output not validated, CWE-862 and CWE-863 access of tools and retrieval, CWE-250 needless rights, CWE-200 exposure, CWE-770 no limit. For an effect such as running a command, use the CWE of the effect.

Sources: OWASP Top 10 for LLM Applications 2025, CWE.
