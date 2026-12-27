# MCP servers and clients

An MCP server is an API whose caller is a model, driven by text that neither side controls. Decide first how it runs: over `stdio` as a child process of one user, or over HTTP, where the rules of every web service hold.

## A server over HTTP

- **Who may connect?** `mcp.run(transport="streamable-http")`, `StreamableHTTPServerTransport`, `createMcpHandler` start without authentication unless the code adds it (`auth=`, `TokenVerifier`, `requireBearerAuth`, middleware). A server for one machine binds to `127.0.0.1` and checks the `Origin` header, or any web page can reach it through DNS rebinding. Look for `0.0.0.0`, `Access-Control-Allow-Origin: *`, and protection switched off (`enable_dns_rebinding_protection=False`).
- **Is the token meant for this server?** The signature and expiry are not enough: the audience has to be this server. A verifier without an audience check (`verify_aud: False`, `jwt.decode` of the payload alone) accepts a token that the user gave to another service.
- **Token passthrough**: the server takes the token of the client and sends the same one to an API behind it. The specification forbids it. Signal: the `Authorization` header of the request copied into an outgoing call. Sound: token exchange, or a token of its own for the API, stored per user.
- **Confused deputy in an OAuth proxy**: one fixed client ID at the provider, clients that register themselves, and no consent page of its own for each client. The provider remembers the consent and sends the code to a client the user never approved. Check: consent stored per user and client before the redirect, `redirect_uri` compared exactly, `state` random, set only after the consent and used once.
- **Rights per tool**: a valid token is not a permission. Each tool checks scope and object for the user of the token. One scope for everything (`*`, `full-access`) makes every stolen token complete.
- **Handles**: since the version of 2026-07-28 the protocol has no sessions. A cart, job or conversation ID that a tool returns comes back as an argument; the server has to look it up together with the user. In older versions the same holds for `Mcp-Session-Id`, which is no login.

## Any server

- **Arguments are requests**: JSON Schema or Zod check the type. Follow each value to its command, query, path and URL. Many real weaknesses of MCP servers are plain command injection and path traversal: `exec(`git log ${branch}`)`, a file tool whose root check is `startsWith`, resource URIs such as `file://{path}`.
- **Credentials of the server**: a server with one powerful key acts for everyone who reaches it. Compare its rights with its tools.
- **Results**: text of outsiders (issues, mails, pages) returned by a tool steers the client. The server cannot fix that, but it can limit what it returns, name the origin and keep secrets, stack traces and other users' data out. A server that reads the text of outsiders and also holds private data and a tool that writes offers the complete path.
- **Limits**: time, size of the result and number of calls.
- **`stdio`**: whoever starts it already is the user, so missing authentication is no finding. What outsiders can put into its arguments is.
- Asking the user for a password or key through form elicitation is forbidden; it has to go through a URL.

## A client or host

- **Tool descriptions are text of the server.** They enter the prompt before any tool is called, and can tell the model to use other tools or to pass on data. Annotations such as `readOnlyHint` are claims. Signals: every tool of a server given to the agent, server addresses from users or a database, approval that depends on an annotation.
- **Descriptions change**: approved once, different later. Sound: pinned version of the server, an allowlist of tools, a new approval when name, description or schema changes.
- **Names collide**: two servers with a tool `search`; the second one gets what was meant for the first. Sound: a prefix set by the client.
- **Starting local servers**: `StdioClientTransport({ command })` or `stdio_client` with a command from a request, a repo or a database runs programs. `npx -y package` without a version runs whatever is published today.
- **Addresses from the server**: metadata and OAuth addresses that a client on a server fetches are SSRF; one opened with a shell is a command; only `https:` may be opened.

## No control

A description that says who may call the tool; hiding a tool from `tools/list` while `tools/call` still runs it; a secret path; a check of the client name.

## Typical false alarms

- No authentication on `stdio`, or behind a gateway that the repo shows
- A local server that can read the files of its user, when that is its purpose and its root is checked
- A token passed on to an API that is the same service, with the same audience

CWE: CWE-306 no authentication, CWE-287 and CWE-863 audience and scope, CWE-441 confused deputy, CWE-1385 and CWE-346 origin, CWE-78, CWE-22, CWE-918, CWE-829 unpinned server.

Sources: Model Context Protocol, version 2026-07-28: Authorization, Streamable HTTP, Tools and Security Best Practices; OWASP Top 10 for Agentic Applications 2026, ASI02, ASI03 and ASI04 (December 2025).
