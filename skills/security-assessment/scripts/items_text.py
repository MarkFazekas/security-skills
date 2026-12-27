"""Finds items in source code that is not Python, with patterns.

Every pattern has bounded repeats and is tried once per position, so the time grows with
the size of the file and not with what is in it. Comments and strings are searched like
code: telling them apart without a parser would let a quote or "/*" hide what follows.
"""
import re

SEGMENT = 200  # characters that identify an item within its file


# Where a model is called without a client library.
MODEL_HOST = (r"api\.openai\.com|\.openai\.azure\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com"
              r"|bedrock-runtime|openrouter\.ai/api|api\.(?:mistral|groq|cohere|deepseek|together|x|perplexity|fireworks)\.(?:ai|com|xyz)|api-inference\.huggingface\.co|:11434/(?:api|v1)|/v1/(?:chat/completions|messages|embeddings)\b")


# The last part of a value that probably holds data about a person, or a secret. "user" is a whole record; "user.id" is not one.
SENSITIVE = re.compile(r"(?i)(?:^|[._])(?:(?:current_?|auth_?)?user|customer|patient|person|member|employee|profile|recipient|username|full_?name"
                       r"|(?:user_?|customer_?)?e_?mail(?:_?address)?|phone(?:_?number)?|address|birth_?(?:day|date)|ssn|iban"
                       r"|passw(?:or)?d|secret|(?:access_?|refresh_?|id_?|auth_?)?token|api_?key|authorization|cookies?|headers|body|payload|form_?data"
                       r"|prompt|messages)\Z")
# These calls keep the value itself back.
HARMLESS = {"len", "type", "bool", "hash", "mask", "redact", "count", "sizeof", "typeof"}


def rules(*rows):
    """Indexes (kind, names, receiver, mention) by the last part of the called name.

    `receiver` is a pattern for what comes before the name: None is anything, "" is
    nothing. `mention` is a pattern that has to occur somewhere in the file.
    """
    index = {}
    for kind, names, receiver, *mention in rows:
        pattern = None if receiver is None else re.compile(receiver or r"\A\Z")
        for name in names.split():
            index.setdefault(name, []).append((kind, pattern, mention[0] if mention else None))
    return index


class Matcher:
    """Applies such an index to the calls of one file."""

    def __init__(self, index, text):
        self.index, self.text, self.mentioned = index, text, {}

    def kinds(self, name, receivers):
        found = set()
        for kind, pattern, mention in self.index.get(name, ()):
            if pattern and not any(pattern.search(receiver) for receiver in receivers):
                continue
            if mention is None or self._mentions(mention):
                found.add(kind)
        return found

    def _mentions(self, pattern):
        if pattern not in self.mentioned:
            self.mentioned[pattern] = re.search(pattern, self.text) is not None
        return self.mentioned[pattern]


# A called name, with up to 80 characters of type arguments.
CALL = re.compile(r"(?<![\w$])([\w$]{1,60}!?)\s{0,8}(?:::\s{0,4})?(?:<[^(;]{0,80}>)?\(")
RECEIVER = re.compile(r"[)\]]?[\w$?.!]*\Z")
DEFINITION = re.compile(r"\b(?:function|def|func|fn|sub|fun)\s{1,8}\Z")
SQL = re.compile(
    r"""["'`]\s{0,40}(?:SELECT\s[^;"'`]{1,200}?\sFROM\s|INSERT\s{1,8}INTO\s|DELETE\s{1,8}FROM\s|UPDATE\s{1,8}[^\s;]{1,80}\s{1,8}SET\s)""",
    re.IGNORECASE,
)
# A slash after one of these starts a regex, not a division.
REGEX_START = re.compile(r"(?:(?:[(,=:\[!&|?{;]|=>)\s{0,80}|\b(?:return|case)\s{1,4})/(?![/*])")
REGEX_REST = re.compile(r"(?:[^/\\\[\r\n]|\\.|\[(?:[^\]\\\r\n]|\\.)*(?:\]|\Z))*(?:/|\Z)")
REGEX_WINDOW = 500

SERVER = r"""['"](?:express|fastify|hono|koa|koa-router|@koa/router|restify|polka|elysia|itty-router|@hapi/hapi)['"/]"""
PROCESS = r"child_process|\bexeca\b|\bshelljs\b"
NOT_A_REGEX = r"\A(?!\?\Z|[A-Z\d_]+\Z|(?i:.*(?:re|regexp?|pattern|rx))\Z)"
ROUTER = r"(?i)(?:^|\.)\w*(?:app|router|server|fastify|routes?|hono)\Z"

JAVASCRIPT_CALLS = rules(
    ("regex", "RegExp", None),
    ("regex", "regex", r"."),
    ("shell", "exec execSync execFile execFileSync spawn spawnSync fork", NOT_A_REGEX, PROCESS),
    ("shell", "exec execSync execFile execFileSync spawnSync execa execaSync execaCommand execaCommandSync", ""),
    ("shell", "spawn", r"\A(?:Bun)?\Z"),
    ("shell", "Command", r"\ADeno\Z"),
    ("dynamic-code", "eval Function runInNewContext runInContext runInThisContext compileFunction", None),
    ("dynamic-code", "Script", r"\Avm\Z"),
    ("file", "readFile readFileSync writeFile writeFileSync appendFile appendFileSync createReadStream "
             "createWriteStream unlinkSync rmSync rmdirSync mkdirSync readdir readdirSync renameSync "
             "copyFile copyFileSync symlink symlinkSync mkdtemp openSync chmodSync sendFile "
             "readTextFile writeTextFile multer diskStorage serveStatic", None),
    ("file", "open rm rmdir mkdir unlink rename cp link chmod chown readlink opendir", r"(?i)(?:^|\.)(?:fs\w*|promises)\Z"),
    ("file", "open rm rmdir mkdir unlink rename cp chmod opendir", "", r"""['"](?:node:)?fs(?:/promises)?['"]"""),
    ("file", "static", r"\Aexpress\Z"),
    ("file", "download attachment", r"(?:^|\.)res(?:ponse)?\Z"),
    ("file", "file write", r"\ABun\Z"),
    ("http-client", "$fetch ofetch axios got ky needle superagent urlopen WebSocket", ""),
    ("http-client", "fetch", None),
    ("http-client", "get post put patch delete head options request", r"(?i)(?:^|\.)\$?(?:axios\w*|got|ky|superagent|needle|undici|https?)\Z"),
    ("http-client", "get post put patch delete request", r"(?i)(?:^|\.)\w*(?:api|client|http|instance)\Z"),
    ("http-client", "request", "", r"""['"](?:request|undici|(?:node:)?https?)['"]"""),
    ("http-client", "connect createConnection", r"\A(?:net|tls)\Z"),
    ("database", "$queryRaw $queryRawUnsafe $executeRaw $executeRawUnsafe queryRaw executeRaw whereRaw orderByRaw "
                 "havingRaw selectRaw joinRaw fromRaw createQueryBuilder executeSql", None),
    ("database", "findMany findUnique findUniqueOrThrow findFirst findFirstOrThrow createMany updateMany "
                 "deleteMany upsert findOne findById findByIdAndUpdate findByIdAndDelete findOneAndUpdate "
                 "findOneAndDelete findOneAndReplace updateOne deleteOne replaceOne insertOne insertMany "
                 "bulkWrite countDocuments findAll findByPk findAndCountAll findOrCreate mapReduce", r"."),
    ("database", "query execute raw", r"."),
    ("database", "create update delete count aggregate groupBy", r"(?i)(?:^|\.)(?:prisma\w*|db|tx)\."),
    ("database", "select insert update delete exec prepare run all get batch transaction",
     r"(?i)(?:^|\.)(?:db|\w*database|sqlite|tx|trx|conn|connection|knex)\Z"),
    ("database", "find aggregate create distinct", r"(?:^|\.)[A-Z]\w*\Z", r"mongoose"),
    ("database", "find aggregate distinct", r"\)\.?\Z", r"mongodb|\bcollection\("),
    ("database", "rpc from", r"(?i)supabase"),
    ("database", "knex", ""),
    ("parser", "parse", r"(?i)(?:^|\.)(?:JSON|YAML|superjson|qs|querystring|papa|marked|devalue|flatted|csv|xml\w*|parser)\Z"),
    ("parser", "load loadAll", r"(?i)(?:^|\.)(?:yaml|jsyaml|cheerio)\Z"),
    ("parser", "json", r"\A(?:req|request|c\.req|ctx\.req)\Z"),
    ("parser", "json urlencoded raw text", r"\A(?:express|bodyParser)\Z"),
    ("parser", "DOMParser XMLParser parseString parseStringPromise parseXml parseXmlString unserialize deserialize "
               "AdmZip JSZip loadAsync unzip gunzip gunzipSync unzipSync inflate inflateSync "
               "createGunzip createUnzip brotliDecompress marked matter formidable busboy Busboy sharp", None),
    ("parser", "x extract", r"\Atar\Z"),
    ("endpoint", "get post put patch delete all head options route ws del", ROUTER),
    ("endpoint", "get post put patch delete all head options route del", r"(?i)(?:^|\.)api\Z", SERVER),
    ("endpoint", "createServer serve", r"(?i)\A(?:https?|net|Bun|Deno)?\Z"),
    ("endpoint", "ApolloServer createYoga createHandler onRequest onCall createExpressMiddleware", None),
    ("endpoint", "query mutation subscription", r".", r"(?i)trpc"),
    ("html-sink", "insertAdjacentHTML createContextualFragment setHTMLUnsafe parseHTMLUnsafe", None),
    ("html-sink", "write writeln", r"(?:^|\.)document\Z"),
    ("html-sink", "html append prepend before after", r"(?:^\$\w*|\))\Z", r"(?i)jquery|\$\("),
    ("html-sink", "bypassSecurityTrustHtml bypassSecurityTrustScript bypassSecurityTrustStyle "
                  "bypassSecurityTrustUrl bypassSecurityTrustResourceUrl", None),
    ("model-call", "create stream parse", r"(?:^|\.)(?:completions|responses|messages|embeddings)\Z"),
    ("model-call", "generate edit", r"(?:^|\.)images\Z"),
    ("model-call", "complete stream parse", r"(?:^|\.)chat\Z", r"mistral"),
    ("model-call", "sendMessage sendMessageStream", r"(?i)chat\w*\Z", r"@google/genai|generative-ai|vertexai"),
    ("model-call", "createAndPoll createAndStream", r"(?:^|\.)runs\Z"),
    ("model-call", "toolRunner ToolLoopAgent Experimental_Agent createReactAgent createAgent createToolCallingAgent AgentExecutor "
                   "ChatOllama ChatGroq ChatMistralAI ChatVertexAI ChatBedrockConverse AzureChatOpenAI initChatModel asQueryEngine "
                   "asChatEngine streamUI RealtimeAgent", None),
    ("model-call", "Agent agent", "", r"@openai/agents|@mastra/core|@strands-agents|@google/adk|llamaindex|@voltagent"),
    ("model-call", "generate definePrompt defineFlow", r"(?i)\A(?:ai|genkit)?\Z", r"\bgenkit\b"),
    ("model-call", "generateContent generateContentStream generateText streamText generateObject streamObject "
                   "embedMany useChat useCompletion ChatOpenAI ChatAnthropic ChatGoogleGenerativeAI "
                   "InvokeModelCommand InvokeModelWithResponseStreamCommand ConverseCommand ConverseStreamCommand", None),
    ("model-call", "invoke stream batch streamEvents", r".", r"langchain|langgraph"),
    ("model-call", "chat generate embed", r"(?i)(?:^|\.)(?:ollama|cohere)\Z"),
    ("model-call", "query", "", r"claude-agent-sdk|claude-code"),
    ("model-call", "embed", "", r"""['"]ai['"]"""),
    ("model-call", "run", None, r"@openai/agents|\bAI\.run\("),
    ("agent-tool", "tool", None),
    ("agent-tool", "FunctionTool ToolNode bindTools webSearchTool fileSearchTool codeInterpreterTool computerTool shellTool hostedMcpTool", None),
    ("agent-tool", "dynamicTool DynamicTool DynamicStructuredTool createTool defineTool betaZodTool registerTool "
                   "registerResource registerPrompt setRequestHandler", None),
    ("retrieval", "similaritySearch similaritySearchWithScore similaritySearchVectorWithScore maxMarginalRelevanceSearch asRetriever "
                  "queryPoints nearText nearVector hybridSearch fromDocuments fromTexts addDocuments addVectors cosineDistance "
                  "l2Distance", None),
    ("retrieval", "query upsert fetch deleteMany", r"(?i)(?:^|\.)\w*index\Z|\)\Z", r"@pinecone-database|@upstash/vector"),
    ("retrieval", "query get add upsert", r"(?i)collection\Z", r"chromadb"),
    ("retrieval", "search scroll upsert recommend", r"(?i)(?:qdrant|client)\w*\Z", r"@qdrant"),
    ("retrieval", "bm25 hybrid fetchObjects", r"\.query\Z"),
    ("retrieval", "search query insert hybridSearch", r"(?i)(?:milvus|client)\w*\Z", r"@zilliz/milvus"),
    ("retrieval", "add search getAll", r"(?i)mem(?:ory|0)\w*\Z", r"\bmem0ai\b"),
    ("mcp-server", "McpServer createMcpHandler createSdkMcpServer FastMCP McpAgent", None),
    ("mcp-client", "StdioClientTransport SSEClientTransport StreamableHTTPClientTransport createMCPClient experimental_createMCPClient "
                   "MultiServerMCPClient MCPClient MCPServerStdio MCPServerSSE MCPServerStreamableHttp", None),
    ("mcp-server", "Server", "", r"modelcontextprotocol"),
    ("analytics", "init identify setUser setUserId setUserProperties addUserProperties setContext setExtra boot alias",
     r"(?i)(?:^|\.)(?:sentry|posthog|mixpanel|analytics|amplitude|heap|rudderanalytics|logrocket|fullstory|fs|intercom|datadogrum|bugsnag|rollbar|clarity|hj)\Z"),
    ("background-job", "schedule", r"(?i)(?:^|\.)cron\Z"),
    ("background-job", "CronJob", None, r"""['"]cron['"]"""),
    ("background-job", "Worker", "", r"bullmq|temporalio"),
    ("background-job", "process", r"(?i)queue\Z"),
    ("background-job", "createFunction", r"(?i)inngest\Z"),
)

JAVASCRIPT_DECORATORS = rules(
    ("endpoint", "Controller Get Post Put Patch Delete All Head Options Sse MessagePattern EventPattern "
                 "SubscribeMessage WebSocketGateway Resolver Mutation Subscription", ""),
    ("agent-tool", "Tool", ""),
    ("background-job", "Cron Interval Processor Process OnQueueEvent", ""),
)

HTML_PATTERNS = [
    ("html-sink", re.compile(r"""\bdangerouslySetInnerHTML\b|\.(?:inner|outer)HTML\s{0,8}\+?=(?!=)|\bsrc[dD]oc\s{0,4}=|\bv-html\b|\[innerHTML\]|\{@html\b|\brehypeRaw\b""")),
    ("html-sink", re.compile(r"""\.(?:send|end|write)\(\s{0,8}["'`]\s{0,8}<""")),
    ("html-sink", re.compile(r"""\{\{\{|\|\s{0,4}safe\b|\|\s{0,4}raw\b|\bautoescape\s{1,4}(?:off|false)\b|<%[-=]=?(?=\s)|\{!!""")),
]
JAVASCRIPT_PATTERNS = [
    *HTML_PATTERNS[:2],
    ("database", re.compile(r"(?<![\w$])(?:sql|\$queryRaw|\$executeRaw)(?:<[^`;]{0,80}>)?`")),
    ("shell", re.compile(r"(?<![\w$])\$(?:\([^()`]{0,80}\))?`")),
    ("endpoint", re.compile(
        r"\bexport\s{1,8}(?:async\s{1,8})?(?:function|const|let)\s{1,8}"
        r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|fallback|loader|action|actions|handler|middleware|proxy|getServerSideProps)\b")),
    ("endpoint", re.compile(r"""addEventListener\(\s{0,8}['"](?:fetch|message)['"]""")),
    ("agent-tool", re.compile(r"""\b(?:input_schema|inputSchema)['"]?\s{0,4}:""")),
    ("agent-tool", re.compile(r"""\btype['"]?\s{0,4}:\s{0,4}['"]function['"]""")),
    ("model-call", re.compile(rf"""(?:{MODEL_HOST})[^\s"'`]{{0,200}}""")),
    ("retrieval", re.compile(r"""\.rpc\(\s{0,8}['"]match_""")),
    ("dynamic-code", re.compile(r"""(?<![\w$.])(?:require|import)\(\s{0,8}(?![\s"')])[^)]""")),
]
USE_SERVER = re.compile(r"""["']use server["']""")
EXPORTED_FUNCTION = re.compile(r"\bexport\s{1,8}(?:default\s{1,8})?async\s{1,8}function\b|\bexport\s{1,8}const\s{1,8}[\w$]{1,60}\s{0,8}=\s{0,8}async\b")
DEFAULT_EXPORT = re.compile(r"\bexport\s{1,8}default\b|\bmodule\.exports\s{0,8}=")

# Calls that write a log, or tell another company about a user. They count only when a sensitive value goes in, because
# a large application has thousands of them.
LOGS = re.compile(r"(?i)(?<![\w$])(?:console|[\w$]{0,40}log(?:ger|ging)?|slog)\s{0,8}(?:\?\.|\.|->|::)\s{0,8}"
                  r"(?:log|trace|debug|info|information|notice|warn|warning|error|fatal|critical|log(?:debug|information|warning|error|critical))(?:f|w|ln)?\(")
EVENTS = re.compile(r"(?i)(?<![\w$.])(?:window\.)?(?:posthog|mixpanel|analytics|amplitude|heap|rudderanalytics|segment|logrocket|fullstory|intercom)"
                    r"(?:\.people)?\.(?:capture|track|page|group|log_?event|set|set_once|send)\(|(?<![\w$.])(?:gtag|fbq|logEvent)\(")
MAX_LOOKED_AT = 3_000  # such calls in one file
ARGUMENTS = 300  # characters after such a call that are looked at
QUOTED = re.compile(r"\"(?:[^\"\\\n]|\\.){0,300}\"|'(?:[^'\\\n]|\\.){0,300}'")
TEMPLATE_TEXT = re.compile(r"`[^`$]{0,300}`|(?<=[`}])[^`${}]{0,300}(?=\$\{|`)")
VALUE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60}(?:(?:\?\.|\.|->)[A-Za-z_$][\w$]{0,60}){0,8})(\s{0,4}\()?")
PERSON_VERB, PERSON = r"(?:delete|erase|purge|anonymi[sz]e|pseudonymi[sz]e|forget|export)", r"(?:users?|accounts?|customers?|members?|patients?|employees?|profiles?|personal|inactive|expired|old|gdpr)"
SEPARATED_JOB = re.compile(rf"(?i)(?:^|_){PERSON_VERB}(?:_[a-z0-9]{{1,30}}){{0,3}}_{PERSON}(?:_|\Z)|(?:^|_)(?:gdpr|retention)(?:_|\Z)")
JOINED_JOB = re.compile(rf"(?:\b|_|(?<=[a-z]))(?i:{PERSON_VERB})(?:[A-Z][a-z0-9]{{1,30}}){{0,3}}?(?:Users?|Accounts?|Customers?|Members?|Patients?|Employees?|Profiles?|Personal|Inactive|Expired|Old|Gdpr)(?![a-z])")
FUNCTION = re.compile(r"\b(?:function|func|def|fun|void|Task)\s{1,8}([\w$]{4,80})\s{0,8}[(<]"
                      r"|\b(?:const|let)\s{1,8}([\w$]{4,80})\s{0,8}=\s{0,8}(?:async\b|\(|function\b)"
                      r"|^[ \t]{1,16}(?:(?:public|private|protected|static|async)\s{1,4}){0,3}([\w$]{4,80})\([^()\n]{0,200}\)[^;\n]{0,80}\{[ \t]*$", re.MULTILINE)

GENERAL_CALLS = rules(
    ("regex", "compile", r"(?i)(?:^|\.)(?:re|regex|regexp|pattern)\Z"),
    ("regex", "MustCompile CompilePOSIX MustCompilePOSIX Regex RegExp Regexp NSRegularExpression preg_match preg_match_all "
              "preg_replace preg_replace_callback preg_split preg_grep regex_match regex_search regex_replace "
              "matches replaceAll replaceFirst re_path RegexValidator", None),
    ("regex", "Compile", r"(?:^|\.)regexp\Z"),
    ("regex", "regex", r"\Astd\Z"),
    ("regex", "new", r"\A(?:Regex|Regexp)\Z"),
    ("regex", "match fullmatch search sub subn split findall finditer IsMatch Match Matches Replace Split",
     r"(?:^|\.)(?:re|regex|Regex|Pattern)\Z"),
    ("shell", "system popen Popen shell_exec passthru proc_open pcntl_exec execl execle execlp execv execve execvp "
              "execvpe ProcessBuilder CreateProcess ShellExecute ProcessStartInfo getoutput check_output check_call "
              "capture2 capture2e capture3 popen3 CommandContext spawn", None),
    ("shell", "exec", r"\A\Z|(?i:runtime)|\)"),
    ("shell", "Command", r"(?:^|\.)exec\Z"),
    ("shell", "new", r"\A(?:\w+\.)*Command\Z"),
    ("shell", "Start", r"(?:^|\.)Process\Z"),
    ("shell", "run call", r"\Asubprocess\Z"),
    ("dynamic-code", "eval instance_eval class_eval module_eval create_function assert_options loadstring forName "
                     "getEngineByName parseExpression", None),
    ("file", "open fopen freopen file_get_contents file_put_contents readfile unlink move_uploaded_file "
             "FileInputStream FileOutputStream FileReader FileWriter RandomAccessFile ReadFile WriteFile OpenFile "
             "ReadAll ReadAllText ReadAllBytes WriteAllText WriteAllBytes OpenRead OpenWrite send_file "
             "newInputStream newOutputStream newBufferedReader newBufferedWriter readAllBytes ServeFile FileServer "
             "RemoveAll transferTo SaveAs CopyToAsync readlines", None),
    ("file", "Open Create Remove Rename Mkdir MkdirAll", r"(?:^|\.)(?:os|File)\Z"),
    ("file", "read write open create delete copy move readString writeString read_to_string", r"(?:^|\.)(?:File|Files|FileUtils|fs|File\.|Pathname)\Z"),
    ("http-client", "curl_init curl_exec curl_easy_init fsockopen openConnection openStream URL HttpClient WebClient RestTemplate "
                    "OkHttpClient NewRequest NewRequestWithContext GetAsync PostAsync SendAsync GetStringAsync "
                    "urlopen getForObject getForEntity postForObject postForEntity open_uri", None),
    ("http-client", "Get Post Head PostForm Do", r"(?i)(?:^|\.)(?:http|\w*client)\Z"),
    ("http-client", "get post put patch delete head request new start get_response",
     r"(?:^|\.)(?:requests|httpx|reqwest|HTTP|Http|HTTParty|Faraday|RestClient|Excon|Typhoeus|Guzzle|client)\Z"),
    ("database", "query Query QueryRow QueryContext QueryRowContext ExecContext Exec execute executeQuery "
                 "executeUpdate executeBatch execute_batch exec_query prepareStatement prepareCall createStatement createQuery "
                 "createNativeQuery rawQuery execSQL mysqli_query mysql_query mysqli_multi_query pg_query sqlite_query "
                 "FromSqlRaw FromSqlInterpolated ExecuteSqlRaw ExecuteSqlRawAsync ExecuteSqlCommand SqlCommand "
                 "NpgsqlCommand MySqlCommand SqliteCommand SqlQueryRaw find_by_sql select_all whereRaw selectRaw "
                 "orderByRaw havingRaw query_as queryForObject queryForList PQexec sqlite3_exec mysql_real_query", None),
    ("database", "raw unprepared statement select", r"(?:^|\.)DB\Z"),
    ("database", "Raw", r"(?i)(?:^|\.)(?:db|tx|\w*conn)\Z|\)\Z"),
    ("parser", "ObjectInputStream readObject readUnshared unserialize Unmarshal NewDecoder readValue fromXML XMLDecoder DocumentBuilderFactory "
               "SAXParserFactory XMLInputFactory SAXReader SAXBuilder XmlDocument XmlTextReader DeserializeObject "
               "Deserialize simplexml_load_string simplexml_load_file json_decode yaml_parse BinaryFormatter "
               "LosFormatter NetDataContractSerializer from_str from_slice from_reader ZipInputStream ZipFile "
               "ZipArchive NewReader", None),
    ("parser", "newInstance newDocumentBuilder", r"(?:Factory)\Z"),
    ("parser", "load loads parse safe_load unsafe_load load_file fromJson parseText decode",
     r"(?i)(?:^|\.)(?:marshal|yaml|json|gson|pickle|xml|rexml|nokogiri|oj|psych|objectmapper)\Z"),
    ("parser", "loadXML", None),
    ("endpoint", "HandleFunc Handle MapGet MapPost MapPut MapDelete MapPatch MapControllers MapControllerRoute "
                 "ListenAndServe ListenAndServeTLS add_api_route add_url_rule", None),
    ("endpoint", "GET POST PUT PATCH DELETE Any HEAD OPTIONS Get Post Put Patch Delete Route Group",
     r"(?i)(?:^|\.)(?:\w*router|\w*group|app|api|r|e|g|mux|engine|v\d)\Z"),
    ("endpoint", "get post put patch delete any match resource apiResource group", r"(?:^|\.)Route\Z"),
    ("endpoint", "get post put patch delete any map", r"\$(?:app|router|this\.router)\Z"),
    ("endpoint", "route", r"(?i)(?:router|app|\))\.?\Z"),
    ("endpoint", "get post put patch delete head", "", r"io\.ktor|Sinatra|sinatra|axum"),
    ("html-sink", "raw html_safe HTML Raw MarkupString HtmlString mark_safe Markup", r"\A(?:template|Html|)\Z"),
    ("html-sink", "document_write insertAdjacentHTML", None),
    ("model-call", "create stream", r"(?i)(?:^|\.)\w*(?:completions|responses|messages|embeddings)(?:\(\))?\Z"),
    ("model-call", "CreateChatCompletion CreateChatCompletionStream CreateEmbeddings GenerateContent generateContent InvokeModel "
                   "invokeModel InvokeModelAsync CompleteChat CompleteChatAsync GetResponseAsync GetChatMessageContentAsync", None),
    ("agent-tool", "NewTool AddTool FunctionToolCallback McpServerTool Tool", None),
    ("agent-tool", "tool", ""),
    ("mcp-server", "NewMCPServer AddMcpServer McpServer FastMCP", None),
    ("mcp-server", "sync async", r"(?:^|\.)McpServer\Z"),
)
GENERAL_PATTERNS = [
    ("html-sink", re.compile(r"\.html_safe\b|\.innerHTML\s{0,8}\+?=(?!=)|<%==|\becho\s{1,8}[^;\n]{0,80}\$_(?:GET|POST|REQUEST|COOKIE)")),
    ("endpoint", re.compile(r"[@\[](?:Request|Get|Post|Put|Patch|Delete|Head)Mapping\b|\[(?:Http(?:Get|Post|Put|Patch|Delete|Head)|Route|ApiController)\b"
                            r"|@(?:GET|POST|PUT|PATCH|DELETE|Path|WebServlet|MessageMapping)\b"
                            r"|#\[(?:get|post|put|patch|delete|route)\b")),
    ("endpoint", re.compile(r"""(?m)^[ \t]{0,40}(?:get|post|put|patch|delete|match|resources?|root|mount)[ \t]{1,4}(?::\w|['"]|to:)""")),
    ("endpoint", re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input")),
    ("regex", re.compile(r"[=!]~[ \t]{0,4}(?:m|qr|s)?[/{]")),
    ("dynamic-code", re.compile(r"""\b(?:include|require)(?:_once)?[ \t(]{1,8}[^;\n'"]{0,40}\$|\.constantize\b""")),
    ("model-call", re.compile(rf"""(?:{MODEL_HOST})[^\s"'`]{{0,200}}""")),
    ("agent-tool", re.compile(r"@Tool\b|\[McpServerTool\b|#\[tool\b|\[KernelFunction\b|\binput_schema\b")),
    ("parser", re.compile(r"\bjson_decode\b(?!\()|\bMarshal\.load\b(?!\()")),
]
SHELL_SCRIPT_PATTERNS = [
    ("http-client", re.compile(r"(?<![\w./-])(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)(?=[ \t])")),
    ("dynamic-code", re.compile(r"(?<![\w./-])(?:eval|Invoke-Expression|iex|(?:ba|z|da)?sh[ \t]{1,4}-c)(?=[ \t])")),
    ("database", re.compile(r"(?<![\w./-])(?:psql|mysql|sqlite3|mongosh?)(?=[ \t])")),
]


def javascript_items(text, path):
    yield from _call_items(text, JAVASCRIPT_CALLS, JAVASCRIPT_DECORATORS)
    yield from _pattern_items(text, JAVASCRIPT_PATTERNS)
    yield from _regex_literals(text)
    yield from _personal_data(text)
    if USE_SERVER.search(text):
        yield from _pattern_items(text, [("endpoint", USE_SERVER), ("endpoint", EXPORTED_FUNCTION)])
    if "/pages/api/" in f"/{path}":
        yield from _pattern_items(text, [("endpoint", DEFAULT_EXPORT)])


def markup_items(text, path):
    yield from javascript_items(text, path)
    yield from _pattern_items(text, HTML_PATTERNS[2:])


def general_items(text, path):
    yield from _call_items(text, GENERAL_CALLS, {})
    yield from _pattern_items(text, GENERAL_PATTERNS)
    yield from _personal_data(text)


def shell_script_items(text, path):
    yield from _pattern_items(text, SHELL_SCRIPT_PATTERNS)


def _call_items(text, index, decorators):
    calls, decorated = Matcher(index, text), Matcher(decorators, text)
    queries = set()  # where the arguments of a database call start
    for match in CALL.finditer(text):
        name, start = match[1], match.start()
        if name not in index and name not in decorators:
            continue
        before = text[max(0, start - 80):start]
        if before.endswith("@"):
            kinds = decorated.kinds(name, [""])
        elif DEFINITION.search(before):
            continue
        else:
            kinds = calls.kinds(name, [_receiver(before)])
        if "database" in kinds:
            queries.add(match.end())
        for kind in kinds:
            yield kind, start, _segment(text, start)
    for match in SQL.finditer(text):
        before = text[max(0, match.start() - 80):match.start()]
        if match.start() - len(before) + len(before.rstrip()) not in queries:
            yield "database", match.start(), _segment(text, match.start())


def _receiver(before):
    """What a method is called on, such as "prisma.user"; "?" when it has no name, "" for a plain function."""
    before = re.sub(r"\s*(?:\?\.|\.|->|::)\s*", ".", before)
    return RECEIVER.search(before)[0][:-1] or "?" if before.endswith(".") else ""


def _pattern_items(text, patterns):
    for kind, pattern in patterns:
        for match in pattern.finditer(text):
            yield kind, match.start(), _segment(text, match.start())


def _personal_data(text):
    for kind, calls in (("sensitive-log", LOGS), ("analytics", EVENTS)):
        for number, match in enumerate(calls.finditer(text)):
            # No ordinary file has that many. The rest is listed unseen, so that it cannot cost time or go unnoticed.
            if number >= MAX_LOOKED_AT or _passes_on_sensitive(text[match.end():match.end() + ARGUMENTS]):
                yield kind, match.start(), _segment(text, match.start())
    for match in FUNCTION.finditer(text):
        name = match[1] or match[2] or match[3]
        if is_data_job(name):
            start = match.start(match.lastindex)
            yield "data-job", start, _segment(text, start)


def is_data_job(name):
    """Whether a function deletes, hides or hands out the data of people, by its name."""
    return bool(SEPARATED_JOB.search(name) or JOINED_JOB.search(name))


def _passes_on_sensitive(arguments):
    arguments = re.split(r"\);|\)\s{0,8}(?:\n|\Z)", arguments, maxsplit=1)[0]
    arguments = TEMPLATE_TEXT.sub(" ", QUOTED.sub(" ", arguments))
    for value in VALUE.finditer(arguments):
        parts = re.split(r"\?\.|\.|->", value[1])
        if value[2]:
            # A method gives something about what it is called on. Only for a getter is that known.
            getter = re.match(r"get([A-Z]\w*)", parts[-1])
            parts[-1:] = [getter[1]] if getter and len(parts) > 1 else []
        if parts and SENSITIVE.search(".".join(parts)):
            return True
    return False


def _regex_literals(text):
    position = 0
    while True:
        start = REGEX_START.search(text, position)
        if not start:
            return
        slash = start.end() - 1
        rest = REGEX_REST.match(text, start.end(), start.end() + REGEX_WINDOW)
        # Without an end in sight it is listed all the same: better one too many.
        if rest:
            yield "regex", slash, _segment(text, slash)
        position = max(rest.end() if rest else 0, start.end())


def _segment(text, start):
    return " ".join(text[start:start + SEGMENT].split("\n", 1)[0].split())
