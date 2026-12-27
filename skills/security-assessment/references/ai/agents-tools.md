# Agents and tools

A tool is an endpoint that anyone can call who gets text in front of the model. Its caller is not the user and not the developer.

## Rights compared with the task

For each agent, write down in one line what the feature is for. Then, for each tool it holds:

1. **Is it needed?** Tools left from development, a whole toolkit where one function would do (`toolkit.get_tools()`, every tool of an MCP server), read and write in one tool.
2. **How open is it?** `run_command`, `execute_sql`, `http_request`, `read_file(path)`, a browser: the task almost always needs a narrower one. The more the argument decides, the more the attacker decides.
3. **With whose rights does it act?** A service account, admin key or owner token that serves all users makes the model a confused deputy: the user asks, the server's rights answer. Look for the client that the tool uses and where its credential comes from.
4. **Who fills in the identity?** `user_id`, `tenant`, `account`, `role`, `is_admin` or `approved` as a tool parameter come from the model. They belong to the session and are passed by code: `RunContext`, `ToolRuntime`, `InjectedToolArg`, a closure, `experimental_context`.
5. **Is access checked in the tool?** As in any endpoint: this user, this object, this action. A check when the chat starts, or one that only hides the tool in the interface, leaves the call open.
6. **What do its arguments reach?** Follow each one to commands, queries, paths and URLs as in [prompt-injection.md](prompt-injection.md). A type in the schema limits nothing but the type.

Then look at the **combination**: untrusted text comes in, private data can be read, and something can be sent or changed. Each tool may be fine alone. Fix: split the agent, so that the one that reads the text of others has no rights, and only typed values pass on.

Tools that run at the provider or in the framework (`web_search`, `code_interpreter`, `computer`, `bash`, `allowedTools` and `permission_mode`/`permissionMode: "bypassPermissions"` of an agent SDK) count like your own.

## Approval

An action that cannot be undone, costs money, goes to others or changes rights needs a yes from a person. Signals: `needs_approval`, `needsApproval`, `interrupt(`, `interrupt_before`, `HumanInTheLoopMiddleware`, `canUseTool`, `human_input_mode`. Look for ways around it:

- The model asks in the chat, and its reading of the answer is the approval; or `confirmed: true` is a tool parameter
- The person sees a summary by the model instead of the exact arguments, or the arguments can change between approval and execution
- The approval endpoint does not check who approves, or that the request belongs to them
- A second tool, or a general one such as a shell or HTTP, reaches the same effect without asking
- "Always allow" for a tool with free arguments; an environment variable or a missing callback that means yes
- Everything asks, so everyone clicks yes: report it as advice

Sound: the server stores the exact call, shows it, binds the yes to it and to the user, and runs that and nothing else.

## Generated code

`PythonREPLTool`, `exec(completion)`, `create_pandas_dataframe_agent(..., allow_dangerous_code=True)`, `vm`, `smolagents.CodeAgent` with a local executor. Python without `__builtins__` and Node's `vm` are no sandbox. Sound: a container or micro virtual machine without network, secrets, the Docker socket and other users' files, with limits, thrown away after use.

## Several agents

- A message or hand-off from another agent is untrusted when that agent read untrusted text, and an endpoint for agents needs authentication like any other.
- The rights of the user have to travel with the task. A sub-agent with more rights than the one that calls it is a way up.
- Agents that change their own instructions, tools or configuration files keep an injection alive.

## Tool descriptions

Names, descriptions and schemas are part of the prompt. When they come from a database, a plugin or another server, whoever writes them steers the agent, also in calls to other tools. See [mcp-servers.md](mcp-servers.md).

## No control

"Use only for ..." in a description, a denylist of commands or SQL words, a check of the tool name without its arguments, a guard model in front of the tool.

## Typical false alarms

- A tool that reads public data and whose output goes to the same user
- A powerful tool in a script that only its operator starts, on text the operator wrote. With text of others, it is a finding again
- The rights of the user passed on by token exchange or a client per user, and the service behind it checks them

CWE: CWE-250 needless rights, CWE-441 confused deputy, CWE-862 and CWE-863 missing or wrong check, CWE-639 identity from the model, CWE-94 generated code, CWE-78 command.

Sources: OWASP Top 10 for Agentic Applications 2026, ASI01, ASI02, ASI03, ASI05, ASI07 and ASI09 (December 2025); OWASP GenAI LLM Top 10 2026, LLM03 Excessive Agency (August 2026); OpenAI, "Guardrails and human review" for agents (read December 2026).
