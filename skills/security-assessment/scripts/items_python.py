"""Finds items in Python source code through its syntax tree. The code is parsed, never run."""
import ast
import io
import re
import tokenize
import warnings

from items_text import HARMLESS, MODEL_HOST, SENSITIVE, Matcher, is_data_job, rules

SEGMENT = 300   # bytes that identify an item within its file
MAX_DEPTH = 12  # parts of a dotted name that are looked at
MAX_ORIGINS = 5
# Codecs that decode in quadratic time or turn the text into other code.
REFUSED_ENCODINGS = {"idna", "punycode", "raw_unicode_escape", "unicode_escape", "utf_7"}

RELEVANT = (
    ast.AnnAssign, ast.Assign, ast.AsyncFunctionDef, ast.Call, ast.ClassDef, ast.Dict, ast.FunctionDef,
    ast.Import, ast.ImportFrom, ast.NamedExpr, ast.arg, ast.withitem,
)

DATABASE = r"(?i)(?:^|[._])(?:db|database|session|conn|connection|cursor|cur|engine|tx|transaction|pool)(?:\(\))?\Z"
HTTP_VERBS = "get post put patch delete head options request"

CALLS = rules(
    ("regex", "compile match fullmatch search sub subn split findall finditer template", r"\A(?:re|regex)\Z"),
    ("regex", "contains match fullmatch extract extractall replace split rsplit count findall", r"\.str\Z"),
    ("regex", "re_path RegexValidator RegexField Regexp Regex RegexURLPattern RegexTokenizer", None),
    ("regex", "url", r"\Adjango\.conf\.urls\Z"),
    ("shell", "run call check_call check_output Popen getoutput getstatusoutput", r"(?:^|\.)subprocess\Z"),
    ("shell", "create_subprocess_exec create_subprocess_shell subprocess_exec subprocess_shell exec_command", None),
    ("shell", "system popen startfile execl execle execlp execlpe execv execve execvp execvpe posix_spawn posix_spawnp "
              "spawnl spawnle spawnlp spawnlpe spawnv spawnve spawnvp spawnvpe", r"\Aos\Z"),
    ("shell", "spawn run", r"\A(?:pty|pexpect|invoke|plumbum)\Z"),
    ("dynamic-code", "eval exec compile __import__", r"\A(?:builtins)?\Z"),
    ("dynamic-code", "import_module", None),
    ("dynamic-code", "run_path run_module", r"\Arunpy\Z"),
    ("dynamic-code", "render_template_string from_string", None),
    ("dynamic-code", "Template", r"\A(?:jinja2|mako\.template|django\.template)(?:\.\w+)*\Z"),
    ("file", "open", r"\A(?:io|codecs|os|aiofiles|builtins)?\Z"),
    ("file", "remove unlink rename renames replace mkdir makedirs rmdir removedirs listdir scandir walk chmod chown "
             "symlink link", r"\Aos\Z"),
    ("file", "copy copy2 copyfile copytree move rmtree make_archive", r"\Ashutil\Z"),
    ("file", "read_text read_bytes write_text write_bytes send_file send_from_directory FileResponse StaticFiles "
             "iterdir rglob upload_file upload_fileobj download_file download_fileobj generate_presigned_url "
             "generate_presigned_post mktemp mkstemp NamedTemporaryFile", None),
    ("file", "extract extractall", r"(?i)(?:^|[._])(?:zf|zip\w*|tf|tar\w*|archive)\Z|\A(?:zipfile|tarfile)\."),
    ("file", "open unlink rename mkdir rmdir glob touch chmod symlink_to", r"(?i)(?:^|\.)pathlib\.\w+\(\)|path\w*\Z|(?:^|\.)parent\Z"),
    ("file", "open save delete", r"storage(?:\(\))?\Z"),
    ("http-client", HTTP_VERBS + " stream send", r"\A(?:requests|httpx)(?:\.(?:api|sessions))?(?:\.\w+\(\))?\Z"),
    ("http-client", HTTP_VERBS + " ws_connect", r"\Aaiohttp\.\w+\(\)\Z"),
    ("http-client", HTTP_VERBS, r"(?i)(?:^|[._])(?<!request\.)(?:session|client|http)\Z", r"\b(?:aiohttp|httpx|requests)\b"),
    ("http-client", "urlopen urlretrieve", None),
    ("http-client", "Request", r"\Aurllib\.request\Z"),
    ("http-client", "HTTPConnection HTTPSConnection create_connection SMTP SMTP_SSL FTP FTP_TLS",
     r"\A(?:http\.client|socket|websocket|smtplib|ftplib)\Z"),
    ("http-client", "request urlopen", r"\Aurllib3(?:\.\w+\(\))?\Z"),
    ("http-client", "connect", r"\A(?:websockets|asyncssh)(?:\.\w+)*\Z|\Asocket\.socket\(\)\Z"),
    ("database", "execute executemany executescript execute_sql exec_driver_sql mogrify read_sql read_sql_query "
                 "fetchval fetchrow", None),
    ("database", "query scalar scalars exec fetch fetch_all fetch_one", DATABASE),
    ("database", "text", r"\Asqlalchemy(?:\.\w+)*\Z"),
    ("database", "RawSQL", None),
    ("database", "raw", r"."),
    ("database", "all get filter exclude create get_or_create update_or_create bulk_create bulk_update extra "
                 "aggregate annotate values values_list count first last exists order_by select_related "
                 "prefetch_related using in_bulk aget acreate afirst acount aexists only defer latest earliest",
     r"(?:^|\.)(?:objects|_default_manager)\Z"),
    ("database", "get_object_or_404 get_list_or_404 aget_object_or_404", None),
    ("database", "find find_one insert_one insert_many update_one update_many delete_one delete_many replace_one "
                 "aggregate find_one_and_update find_one_and_delete count_documents distinct", r".",
     r"\b(?:pymongo|motor|mongoengine|beanie)\b"),
    ("parser", "load loads Unpickler", r"\A(?:_?pickle|cPickle|dill|cloudpickle|marshal|joblib|jsonpickle|json|simplejson|orjson|ujson|msgpack|toml|tomllib|torch|numpy|xmltodict|hickle)\Z"),
    ("parser", "decode unpackb unpack", r"\A(?:jsonpickle|msgpack|xmltodict)\Z"),
    ("parser", "parse unparse", r"\Axmltodict\Z"),
    ("parser", "read_pickle read_xml read_html read_excel read_csv read_json", r"\Apandas\Z"),
    ("parser", "open", r"\A(?:shelve|tarfile|zipfile|gzip|bz2|lzma|PIL\.Image)\Z"),
    ("parser", "load load_all safe_load safe_load_all unsafe_load unsafe_load_all full_load full_load_all",
     r"\A(?:ruamel\.)?yaml(?:\.\w+\(\))?\Z"),
    ("parser", "parse fromstring fromstringlist iterparse XML XMLParser parseString HTML HTMLParser document_fromstring "
               "fragment_fromstring make_parser XMLPullParser",
     r"\A(?:xml|lxml|defusedxml|html5lib)(?:\.\w+)*\Z"),
    ("parser", "ZipFile TarFile unpack_archive literal_eval BeautifulSoup model_validate_json parse_raw "
               "decompress DictReader", None),
    ("parser", "reader", r"\Acsv\Z"),
    ("parser", "markdown", r"\A(?:markdown)?\Z", r"\bmarkdown\b"),
    ("endpoint", "path re_path url", r"\Adjango\.(?:urls|conf\.urls)(?:\.\w+)*\Z"),
    ("endpoint", "add_url_rule add_api_route add_api_websocket_route add_resource add_route add_view", None),
    ("endpoint", "Route WebSocketRoute", r"\Astarlette\.routing\Z"),
    ("endpoint", "register", r"(?i)router(?:\(\))?\Z"),
    ("html-sink", "mark_safe SafeString SafeText Markup HTMLResponse", None),
    ("html-sink", "Environment", r"\Ajinja2(?:\.\w+)*\Z"),
    ("model-call", "create stream parse acreate", r"(?:^|\.)(?:completions|responses|messages|embeddings|Completion|ChatCompletion)\Z"),
    ("model-call", "generate edit", r"(?:^|\.)images\Z"),
    ("model-call", "generate_content generate_content_async generate_content_stream invoke_model converse converse_stream "
                   "invoke_model_with_response_stream ChatOpenAI AzureChatOpenAI ChatAnthropic ChatGoogleGenerativeAI "
                   "ChatBedrock init_chat_model create_react_agent AgentExecutor chat_completion text_generation", None),
    ("model-call", "completion acompletion embedding aembedding", r"\Alitellm\Z"),
    ("model-call", "chat generate", r"\A(?:ollama|cohere|vllm)(?:\.\w+\(\))?\Z"),
    ("model-call", "invoke ainvoke stream astream batch abatch astream_events", r".", r"\b(?:langchain|langgraph)\w*\b"),
    ("model-call", "pipeline", r"\Atransformers\Z"),
    ("model-call", "query", r"\A(?:claude_agent_sdk|claude_code_sdk)\Z"),
    ("model-call", "run run_sync run_stream run_streamed", r"\A(?:pydantic_ai\.Agent\(\)|agents\.Runner)\Z"),
    ("model-call", "complete complete_async stream stream_async parse", r"(?:^|\.)chat\Z", r"\bmistralai\b"),
    ("model-call", "send_message send_message_stream", r"(?i)chat\w*(?:\(\))?\Z", r"\bgoogle\.genai\b|\bfrom google import genai\b|generativeai|vertexai"),
    ("model-call", "create create_and_poll create_and_stream stream submit_tool_outputs", r"(?:^|\.)runs\Z", r"\bopenai\b"),
    ("model-call", "responses aresponses text_completion", r"\Alitellm\Z"),
    ("model-call", "tool_runner ChatOllama ChatGroq ChatMistralAI ChatCohere ChatVertexAI ChatBedrockConverse create_tool_calling_agent "
                   "create_openai_functions_agent create_openai_tools_agent initialize_agent create_sql_agent "
                   "create_pandas_dataframe_agent create_csv_agent LLMChain RetrievalQA ConversationalRetrievalChain "
                   "create_retrieval_chain as_query_engine as_chat_engine FunctionAgent ReActAgent AgentWorkflow AssistantAgent "
                   "UserProxyAgent ConversableAgent initiate_chat ChatCompletionAgent OpenAIGenerator OpenAIChatGenerator "
                   "AnthropicChatGenerator ToolCallingAgent CodeAgent LlmAgent ClaudeSDKClient ClaudeAgentOptions", None),
    ("model-call", "create_agent", r"\Alangchain(?:\.\w+)*\Z"),
    ("model-call", "Agent Crew", r"\A(?:agents|pydantic_ai|crewai|agno|phi|strands|google\.adk|agent_framework|livekit)(?:\.\w+)*\Z"),
    ("model-call", "kickoff kickoff_async", r".", r"\bcrewai\b"),
    ("model-call", "ChainOfThought Predict ReAct ProgramOfThought LM", r"\Adspy\Z"),
    ("retrieval", "similarity_search similarity_search_with_score similarity_search_by_vector asimilarity_search "
                  "similarity_search_with_relevance_scores max_marginal_relevance_search as_retriever get_relevant_documents "
                  "near_text near_vector near_object query_points search_points upsert_points from_documents afrom_documents "
                  "from_texts afrom_texts add_documents aadd_documents add_texts aadd_texts cosine_distance l2_distance "
                  "max_inner_product VectorStoreIndex", None),
    ("retrieval", "query upsert fetch search", r"(?i)(?:^|[._])(?:index|pinecone\w*)(?:\(\))?\Z", r"(?i)\bpinecone\b"),
    ("retrieval", "query get add upsert update", r"(?i)collection(?:\(\))?\Z", r"\bchromadb\b"),
    ("retrieval", "search scroll upsert recommend retrieve", r"(?i)(?:qdrant\w*|client)(?:\(\))?\Z", r"\bqdrant_client\b"),
    ("retrieval", "bm25 hybrid fetch_objects", r"\.query\Z"),
    ("retrieval", "search query insert upsert hybrid_search", r"(?i)(?:milvus\w*|client|collection)(?:\(\))?\Z", r"\bpymilvus\b"),
    ("retrieval", "search add", r"(?i)index\w*\Z", r"\bfaiss\b"),
    ("retrieval", "search", r"(?i)(?:table|tbl)(?:\(\))?\Z", r"\blancedb\b"),
    ("retrieval", "add search get_all", r"\Amem0(?:\.\w+)*\(\)\Z"),
    ("retrieval", "put aput search asearch", r"(?i)(?:^|[._])store\Z", r"\blanggraph\b"),
    ("agent-tool", "StructuredTool FunctionTool ToolNode PythonREPLTool PythonAstREPLTool ShellTool BashProcess HostedMCPTool "
                   "CodeInterpreterTool ComputerTool WebSearchTool FileSearchTool LocalShellTool", None),
    ("agent-tool", "from_function", r"Tool\Z"),
    ("agent-tool", "Tool", r"\A(?:langchain\w*|mcp|pydantic_ai|agents)(?:\.\w+)*\Z"),
    ("agent-tool", "add_tool bind_tools", None),
    ("mcp-server", "FastMCP MCPServer create_sdk_mcp_server", None),
    ("mcp-client", "stdio_client sse_client streamablehttp_client streamable_http_client MCPServerStdio MCPServerSse "
                   "MCPServerStreamableHttp MCPServerHTTP MultiServerMCPClient MCPToolset McpToolset MCPClient", None),
    ("mcp-server", "Server", r"\Amcp\.server(?:\.\w+)*\Z"),
    ("analytics", "init set_user set_context set_extra", r"\Asentry_sdk(?:\.\w+)*\Z"),
    ("analytics", "identify alias set", r"(?i)(?:^|\.)(?:posthog|analytics|amplitude|mixpanel)(?:\.\w+)*(?:\(\))?\Z"),
    ("analytics", "init configure", r"\A(?:rollbar|bugsnag)\Z"),
    ("background-job", "add_job add_periodic_task", None),
)

# They count only when a sensitive value goes in, because a large application has thousands of them.
TELLING_CALLS = rules(
    ("sensitive-log", "debug info warning warn error exception critical fatal log", r"(?i)(?:^|[._])(?:log|logger|logging)(?:\(\))?\Z|\A(?:logging|structlog|loguru)\."),
    ("sensitive-log", "print", r"\A(?:builtins)?\Z"),
    ("analytics", "capture track page group people_set", r"(?i)(?:^|\.)(?:posthog|analytics|amplitude|mixpanel|segment)(?:\.\w+)*(?:\(\))?\Z"),
)
MAX_VALUES = 200  # that are looked at in the arguments of one call

DECORATORS = rules(
    ("endpoint", "get post put patch delete head options trace route websocket websocket_route api_route",
     r"\A(?!(?:.*\.)?mock\Z)."),
    ("endpoint", "api_view action require_http_methods view_config expose", None),
    ("agent-tool", "tool function_tool tool_plain call_tool list_tools read_resource get_prompt kernel_function "
                   "beta_tool beta_async_tool", None),
    ("agent-tool", "resource prompt", r"(?i)mcp|server"),
    ("background-job", "shared_task periodic_task scheduled_job", None),
    ("background-job", "task actor db_task db_periodic_task job", r"(?i)\A(?:celery|huey|dramatiq|django\.tasks|rq|procrastinate|arq)(?:\.\w+)*(?:\(\))?\Z|(?:^|[._])(?:celery\w*(?:\.app)?|huey|scheduler)\Z"),
)

ENDPOINT_CLASS = re.compile(r"(?:View|ViewSet|Resource|HTTPEndpoint|WebSocketEndpoint|Consumer|RequestHandler)\Z")
TOOL_CLASS = re.compile(r"(?:^|\.)BaseTool\Z")
JOB_CLASS = re.compile(r"(?:^|\.)(?:BaseCommand|CronJobBase)\Z")
HOST = re.compile(MODEL_HOST)
# Tools that the provider or the client runs, by the type in the request.
BUILT_IN_TOOL = re.compile(r"(?:computer|bash|text_editor|code_execution|web_search|web_fetch)_\d{8}|code_interpreter|file_search"
                           r"|computer_use_preview|web_search(?:_preview)?|local_shell|mcp")
REGEX_NAME = re.compile(r"(?i)(?:^|_)(?:regex(?:es)?|regexps?|patterns?|re)\Z")
SQL = re.compile(
    r"\s{0,200}(?:SELECT\s.{1,300}?\sFROM\s|INSERT\s{1,8}INTO\s|DELETE\s{1,8}FROM\s|UPDATE\s{1,8}\S{1,80}\s{1,8}SET\s)",
    re.IGNORECASE | re.DOTALL)


def decode(source):
    """The text of a Python file, by the encoding it declares."""
    encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    if encoding.lower().replace("-", "_") in REFUSED_ENCODINGS:
        raise ValueError(f"unsupported encoding {encoding}")
    return source.decode(encoding).replace("\r\n", "\n").replace("\r", "\n")


def python_items(text, path):
    """Yields (kind, line, identifying text) for each item."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # the assessed code's own syntax warnings
        nodes = [node for node in ast.walk(ast.parse(text)) if isinstance(node, RELEVANT)]
    lines = text.encode("utf-8", "surrogatepass").split(b"\n")

    def item(kind, node):
        # The line shows the same text whatever the Python version; ast.unparse does not.
        code, start = b"", node.col_offset
        last = node.end_lineno
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            last = node.lineno  # without the body
        for number in range(node.lineno, last + 1):
            end = start + SEGMENT
            if number == node.end_lineno:
                end = min(end, node.end_col_offset)
            code += lines[number - 1][start:end] + b" "
            start = 0
            if len(code) > SEGMENT:
                break
        return kind, node.lineno, " ".join(code[:SEGMENT].decode("utf-8", "replace").split())

    names = Names(nodes)
    calls, telling, decorators = Matcher(CALLS, text), Matcher(TELLING_CALLS, text), Matcher(DECORATORS, text)
    for node in nodes:
        kinds = set()
        if isinstance(node, ast.Call):
            name, receivers = names.resolve(node.func)
            kinds |= calls.kinds(name, receivers)
            told = telling.kinds(name, receivers)
            if told and _passes_on_sensitive(node):
                kinds |= told
            if any(k.arg in ("pattern", "regex") and _can_be_text(k.value)
                   or k.arg and k.arg.endswith(("__regex", "__iregex")) for k in node.keywords):
                kinds.add("regex")
            if any(k.arg == "shell" for k in node.keywords):
                kinds.add("shell")
            if any(SQL.match(_leading_text(argument)) for argument in node.args[:2]):
                kinds.add("database")
            if any(HOST.search(_leading_text(argument)) for argument in (*node.args[:2], *(k.value for k in node.keywords))):
                kinds.add("model-call")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                target = decorator.func if isinstance(decorator, ast.Call) else decorator
                for kind in decorators.kinds(*names.resolve(target)):
                    yield item(kind, decorator)
            if [a.arg for a in node.args.args] == ["event", "context"]:
                yield item("endpoint", node)
            if is_data_job(node.name):
                yield item("data-job", node)
        elif isinstance(node, ast.ClassDef):
            for base in node.bases:
                name = names.resolve(base)[0]
                if ENDPOINT_CLASS.search(name):
                    kinds.add("endpoint")
                if TOOL_CLASS.search(name):
                    kinds.add("agent-tool")
                if JOB_CLASS.search(name):
                    kinds.add("background-job")
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(REGEX_NAME.search(_last_name(target)) for target in targets) and _is_text(node.value):
                kinds.add("regex")
            if HOST.search(_leading_text(node.value)):
                kinds.add("model-call")
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                key, value = (n.value if isinstance(n, ast.Constant) else None for n in (key, value))
                if key in ("input_schema", "inputSchema") or (key == "type" and isinstance(value, str)
                                                                  and (value == "function" or BUILT_IN_TOOL.fullmatch(value))):
                    kinds.add("agent-tool")
        for kind in kinds:
            yield item(kind, node)


class Names:
    """Traces names back to what they were imported from or created by, file-wide."""

    def __init__(self, nodes):
        self.imported, self.starred, self.created = {}, [], {}
        for node in nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        self._add(self.imported, alias.asname, alias.name)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name != "*":
                        self._add(self.imported, alias.asname or alias.name, f"{node.module or ''}.{alias.name}")
                    elif node.module and len(self.starred) < MAX_ORIGINS:
                        self.starred.append(node.module)
        for node in nodes:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._create(target, node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                self._create(node.target, node.value)
            elif isinstance(node, ast.withitem) and node.optional_vars:
                self._create(node.optional_vars, node.context_expr)
            elif isinstance(node, ast.arg) and isinstance(node.annotation, (ast.Name, ast.Attribute)):
                for origin in self._origins(_dotted(node.annotation)):
                    self._add(self.created, node.arg, f"{origin}()")

    @staticmethod
    def _add(table, name, origin):
        known = table.setdefault(name, [])
        if origin not in known and len(known) < MAX_ORIGINS:
            known.append(origin)

    def _create(self, target, value):
        if isinstance(value, ast.Await):
            value = value.value
        if isinstance(target, (ast.Name, ast.Attribute)) and isinstance(value, ast.Call):
            for origin in self._origins(_dotted(value)):
                self._add(self.created, _dotted(target), origin)

    def _origins(self, dotted):
        """The full names a dotted name can stand for, by the imports of the file."""
        base, dot, rest = dotted.partition(".")
        call = "()" if base.endswith("()") else ""
        base = base[:len(base) - len(call)]
        if base in self.imported:
            return [origin + call + dot + rest for origin in self.imported[base]]
        return [dotted, *(f"{module}.{dotted}" for module in self.starred)]

    def resolve(self, node):
        """The last part of a called name, and everything it may be called on."""
        dotted = _dotted(node)
        name = dotted.rpartition(".")[2]
        full = self._origins(dotted)
        receiver = dotted.rpartition(".")[0]
        for known in (receiver, receiver.partition(".")[0]):
            full += [f"{origin}{receiver[len(known):]}.{name}" for origin in self.created.get(known, ())]
        # An import can give the name another one: "from re import search as find".
        name = next((f.rpartition(".")[2] for f in full if f != dotted), name) if not receiver else name
        return name, [f.rpartition(".")[0] for f in full if f.rpartition(".")[2] == name]


def _dotted(node):
    """Such as "User.objects.filter()"; "?" stands for anything that has no name."""
    parts, call = [], ""
    for _ in range(MAX_DEPTH):
        if isinstance(node, ast.Attribute):
            parts.append(node.attr[:80] + call)
            node, call = node.value, ""
        elif isinstance(node, ast.Call):
            node, call = node.func, "()"
        elif isinstance(node, (ast.Subscript, ast.Await)):
            node = node.value
        elif isinstance(node, ast.Name):
            parts.append(node.id[:80] + call)
            break
        else:
            parts.append("?")
            break
    return ".".join(reversed(parts))


def _passes_on_sensitive(call):
    """Whether an argument holds data about a person or a secret, by the names of the values in it."""
    waiting = [*call.args, *(k.value for k in call.keywords)]
    for _ in range(MAX_VALUES):
        if not waiting:
            break
        node = waiting.pop()
        if isinstance(node, (ast.Name, ast.Attribute)):
            if SENSITIVE.search(_dotted(node)):
                return True
        elif isinstance(node, ast.Call):
            if _last_name(node.func) not in HARMLESS:
                # A method gives something about what it is called on.
                waiting += [*([node.func.value] if isinstance(node.func, ast.Attribute) else []), *node.args, *(k.value for k in node.keywords)]
        elif isinstance(node, ast.Subscript):
            key = getattr(node.slice, "value", None)
            if isinstance(key, str) and SENSITIVE.search(key):
                return True
            waiting.append(node.value)
        elif isinstance(node, (ast.JoinedStr, ast.FormattedValue, ast.BinOp, ast.BoolOp, ast.IfExp, ast.Dict, ast.List, ast.Tuple, ast.Starred, ast.Await)):
            waiting += [child for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
    return False


def _last_name(target):
    return getattr(target, "id", None) or getattr(target, "attr", None) or ""


def _is_text(node):
    """A string, or a list of strings."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return bool(node.elts) and _is_text(node.elts[0])
    return isinstance(node, ast.JoinedStr) or isinstance(node, ast.Constant) and isinstance(node.value, str)


def _can_be_text(node):
    return not isinstance(node, ast.Constant) or isinstance(node.value, str)


def _leading_text(node):
    """The start of a string. When the string goes on with a value, " FROM " stands for the rest."""
    rest = ""
    for _ in range(MAX_DEPTH):
        if isinstance(node, (ast.BinOp, ast.JoinedStr)):
            rest = " FROM "
        if isinstance(node, ast.BinOp):
            node = node.left
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            node = node.func.value
        elif isinstance(node, ast.JoinedStr) and node.values:
            node = node.values[0]
        else:
            break
    value = getattr(node, "value", None)
    return value[:600] + rest if isinstance(node, ast.Constant) and isinstance(value, str) else ""
