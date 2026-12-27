# Retrieval, vector stores and memory

Two questions: may this user read what the search returns, and who could have written it?

## Access at retrieval time

The filter belongs in the query to the index, with a value from the verified session. After the search it is too late: the text is in the prompt, or the count and scores already tell something. In the prompt it is no filter at all.

| Store | Where the scope has to be |
|---|---|
| Pinecone | `namespace=` or `filter=` in `query` |
| Chroma | `where=` in `query`, or a collection for each tenant |
| Qdrant | `query_filter=` / `filter:` in the search |
| Weaviate | `with_tenant(...)` / `.withTenant(...)` |
| pgvector, Supabase | `WHERE tenant_id = ...` next to the `ORDER BY embedding <=> ...`, or row-level security with a role that does not bypass it. A `match_documents` function with `SECURITY DEFINER`, or the service key, does bypass it |
| LangChain, LlamaIndex | `search_kwargs={"filter": ...}`, `filters=`; look at each place that builds the retriever |

Check for each search:

1. **Is there a scope at all?** `as_retriever()` or `similarity_search(question)` over an index that holds data of several users is a finding.
2. **Where does the value come from?** From the session: sound. From the request body, a header without a check, or a tool argument that the model fills in: whoever writes the text chooses the tenant.
3. **Does it fail closed?** `filter=None` when the user has no tenant, or an exception that falls back to a search without a filter.
4. **Is it as fine as the source?** Documents with their own permissions need these on every chunk, and need to follow when access is withdrawn or the document is deleted. An index filled by a service account that can read everything has lost them.
5. **Other ways to the same text**: endpoints that take a document or chunk ID, a debug endpoint with sources, a keyword search next to the vector search, raw scores in the response, exports and backups. Embeddings can be turned back into much of their text, so protect them like it.

**Caches**: a semantic cache (`GPTCache`, `RedisSemanticCache`) or a cached answer without the user or tenant in its key gives one user the answer of another.

## Who can write to it?

Everything that enters the index is read by a model later, in the session of someone else. Follow the ingestion: uploads, crawlers, tickets, mail, wiki pages, partner feeds.

- Text that outsiders can add to an index whose readers have more rights or tools than they have: an indirect injection that waits. Follow it to the effect as in [prompt-injection.md](prompt-injection.md).
- One index for public and internal sources. Sound: separate indexes, or the origin stored by code and used as a filter.
- `FAISS.load_local(..., allow_dangerous_deserialization=True)`, `pickle` and similar: code runs when the index file comes from others.

## Memory and history

Memory is a prompt that lasts. Signals: `mem0`, `store.put(`, `save_memory` tools, `ConversationBufferMemory`, a `threads` or `sessions` table, a summary that is written back.

- **Key**: a `thread_id`, `session_id` or `user_id` from the client that no check binds to the session lets one user read or steer the conversation of another. This is the most common one.
- **Poisoning**: a model that read untrusted text may write to memory. The instruction then acts in every later session, also in ones with other tools. Sound: the code decides what is stored, as typed fields and not free instructions; the user sees and can delete it; memory never leads to an action without approval.
- **Shared memory** between users, tenants or agents: what one writes, all obey.
- **Roles from the client**: an endpoint that accepts the whole `messages` array lets the caller invent system messages, answers of the assistant and tool results. Sound: the server keeps the history and takes only the new user text.

## No control

- "Only use documents of the current user" in a prompt
- Filtering the results after `top_k`, when the rejected ones still reach the prompt, a log or a count. When they do not, it is weak but no leak; say which it is
- An unguessable ID as the only protection

## Typical false alarms

- An index with only public documents, or one index for a single customer's installation
- A scope set one layer lower: a retriever built per tenant, a wrapper that adds the filter, row-level security. Look there before you report
- Threads whose lookup joins on the owner

CWE: CWE-862 or CWE-639 for missing or client-chosen scope, CWE-1427 for poisoned text, CWE-502 for a loaded index file.

Sources: OWASP GenAI LLM Top 10 2026, LLM09 Vector and Embedding Weaknesses and LLM02 Sensitive Information Disclosure (August 2026); OWASP Top 10 for Agentic Applications 2026, ASI06 Memory & Context Poisoning (December 2025).
