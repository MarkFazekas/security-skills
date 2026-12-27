// What the inventory lists, by language. A marker such as «regex file» at the end of a line
// names the kinds that line has to be listed under; no other line may be listed.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { makeRepo, quickScript } from './harness.mjs'

function listsWhatIsMarked(name, files) {
  test(name, async t => {
    const expected = Object.entries(files).flatMap(([file, text]) =>
      text.split('\n').flatMap((line, i) =>
        (line.match(/«(.+)»/)?.[1].split(' ') ?? []).map(kind => `${file}:${i + 1} ${kind}`)))
    const inventory = JSON.parse(await quickScript('inventory.py', [makeRepo(t, { files })]))
    assert.deepEqual(inventory.not_read, [])
    assert.deepEqual(inventory.items.map(i => `${i.file}:${i.line} ${i.kind}`).sort(), expected.sort())
    assert.ok(inventory.items.every(item => item.perspectives.length && !item.test_code))
  })
}

listsWhatIsMarked('Python: FastAPI', { 'api.py': `
import asyncio, httpx, pickle, re as r
from re import search as find, IGNORECASE
from subprocess import run as start
from fastapi import APIRouter, Query, WebSocket
from fastapi.responses import FileResponse, HTMLResponse
from sqlalchemy import text
router = APIRouter()
SLUG_PATTERN = "^[a-z]+$"  # «regex»
@router.get("/items/{name}")  # «endpoint»
async def read(name: str, db: Session, q: str = Query(pattern=SLUG_PATTERN)):  # «regex»
    r.sub("a+", "", name)  # «regex»
    find("b+", name)  # «regex»
    name.search("not a regex")
    await db.execute(text(f"SELECT * FROM items WHERE name = '{name}'"))  # «database database»
    start(["convert", name])  # «shell»
    await asyncio.create_subprocess_shell(name)  # «shell»
    async with httpx.AsyncClient() as remote:
        await remote.get(name)  # «http-client»
    pickle.loads(q)  # «parser»
    eval(q)  # «dynamic-code»
    return FileResponse(name)  # «file»
@router.websocket("/feed")  # «endpoint»
async def feed(socket: WebSocket):
    return HTMLResponse("<p>" + socket.path)  # «html-sink»
` })

listsWhatIsMarked('Python: Django', { 'shop/urls.py': `
from django.urls import include, path, re_path
urlpatterns = [
    path("orders/<int:pk>/", views.order),  # «endpoint»
    re_path(r"^(a+)+$", views.old),  # «endpoint regex»
]
`, 'shop/views.py': `
import requests
from django.core.validators import RegexValidator
from django.db import connection
from django.utils.safestring import mark_safe
from rest_framework.views import APIView
from .models import Order
class OrderView(APIView):  # «endpoint»
    check = RegexValidator("^(b+)+$")  # «regex»
    def get(self, request, pk):
        order = Order.objects.get(pk=pk)  # «database»
        Order.objects.filter(note__regex=request.GET["q"])  # «database regex»
        with connection.cursor() as c:
            c.execute("SELECT 1")  # «database»
        requests.post(order.callback, timeout=5)  # «http-client»
        request.session.get("cart")
        return mark_safe(order.note)  # «html-sink»
` })

listsWhatIsMarked('Python: Flask', { 'site.py': `
import os, yaml, zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.request import urlopen
from flask import Flask, render_template_string, request, send_file
app = Flask(__name__)
@app.route("/import", methods=["POST"])  # «endpoint»
def load():
    yaml.load(request.data, Loader=yaml.Loader)  # «parser»
    ET.fromstring(request.data)  # «parser»
    zipfile.ZipFile(request.files["z"]).extractall("/tmp/x")  # «parser file»
    os.system("ls " + request.args["d"])  # «shell»
    open(request.args["f"]).read()  # «file»
    Path(request.args["f"]).read_text()  # «file»
    urlopen(request.args["u"])  # «http-client»
    get_db().query("SELECT * FROM t WHERE x = " + request.args["x"])  # «database»
    return render_template_string(request.args["t"])  # «dynamic-code»
app.add_url_rule("/file", view_func=lambda: send_file(request.args["f"]))  # «endpoint file»
` })

listsWhatIsMarked('Python: AI components', { 'agent.py': `
import anthropic
from langchain_core.tools import tool
from mcp.server.fastmcp import FastMCP
client = anthropic.Anthropic()
mcp = FastMCP("files")  # «mcp-server»
@mcp.tool()  # «agent-tool»
def read(name: str): ...
@tool  # «agent-tool»
def search(query: str): ...
SCHEMA = {"name": "search", "input_schema": {}}  # «agent-tool»
client.messages.create(tools=[SCHEMA], messages=[])  # «model-call»
` })

listsWhatIsMarked('Python: retrieval, agents and MCP clients', { 'rag.py': `
import chromadb, requests
from agents import Agent, Runner
from crewai import Crew
from google import genai
from langchain_chroma import Chroma
from mcp.client.stdio import stdio_client
from mem0 import Memory
from pinecone import Pinecone
URL = "https://api.openai.com/v1/chat/completions"  # «model-call»
store = Chroma.from_documents(docs)  # «retrieval»
store.similarity_search(question, filter={"tenant": tenant})  # «retrieval»
collection = chromadb.Client().get_collection("all")
collection.query(query_texts=[question])  # «retrieval»
Pinecone().Index("all").query(vector=v)  # «retrieval»
memory = Memory()
memory.add(text, user_id=user)  # «retrieval»
bot = Agent(name="helper", tools=[{"type": "web_search"}])  # «model-call agent-tool»
Runner.run_sync(bot, text)  # «model-call»
Crew(agents=[bot]).kickoff()  # «model-call model-call»
chat = genai.Client().chats.create(model="m")
chat.send_message(text)  # «model-call»
stdio_client(params)  # «mcp-client»
requests.post(f"http://ollama:11434/api/{path}")  # «http-client model-call»
`, 'telegram.py': `
bot.send_message(chat, text)
index.search(x)
store.put(x)
queue.runs.create()
` })

listsWhatIsMarked('TypeScript: retrieval, agents and MCP clients', { 'rag.ts': `
import { Pinecone } from '@pinecone-database/pinecone'
import { Agent, run } from '@openai/agents'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
const index = new Pinecone().index('all')
await index.query({ vector }) // «retrieval database»
await index.namespace(tenant).query({ vector }) // «retrieval database»
await store.similaritySearch(question, 4) // «retrieval»
await supabase.rpc('match_documents', {}) // «retrieval database»
const bot = new Agent({ tools: [webSearchTool()] }) // «model-call agent-tool»
const more = createReactAgent({ llm }) // «model-call»
new StdioClientTransport({ command }) // «mcp-client»
await fetch('https://api.anthropic.com/v1/messages', {}) // «http-client model-call»
`, 'http.ts': `
import http from 'node:http'
const agent = new Agent({ keepAlive: true })
` })

listsWhatIsMarked('TypeScript: Node', { 'server.ts': `
import { exec } from 'node:child_process'
import express from 'express'
import fs from 'node:fs/promises'
import yaml from 'js-yaml'
const app = express()
const SLUG = /^([a-z]+)+$/i // «regex»
app.get('/files/:name', async (req, res) => { // «endpoint»
  const half = req.query.a / 2 / 3
  SLUG.exec(req.params.name)
  exec('convert ' + req.params.name) // «shell»
  await fs.readFile(req.params.name) // «file»
  await axios.get<User[]>(req.query.url) // «http-client»
  await fetch(req.query.url) // «http-client»
  await db.query(\`SELECT * FROM t WHERE id = \${req.query.id}\`) // «database»
  await prisma.$queryRaw\`SELECT 1\` // «database»
  await prisma
    .user
    .findMany({}) // «database»
  yaml.load(req.body) // «parser»
  JSON.parse(req.body) // «parser»
  new RegExp(req.query.q).test('x') // «regex»
  eval(req.query.code) // «dynamic-code»
  res.send('<h1>' + req.query.title) // «html-sink»
})
` })

listsWhatIsMarked('TypeScript: Next.js and React', { 'app/api/chat/route.ts': `
export async function POST(request: Request) { // «endpoint»
  const { messages } = await request.json() // «parser»
  return streamText({ messages, tools: { // «model-call»
    weather: tool({ // «agent-tool»
      inputSchema: schema, // «agent-tool»
    }),
  } })
}
`, 'app/actions.ts': `'use server' // «endpoint»
export async function rename(id: string) {} // «endpoint»
`, 'pages/api/user.ts': `
export default function handler(req, res) {} // «endpoint»
`, 'components/comment.tsx': `
export function Comment({ html }) {
  useEffect(() => { ref.current.innerHTML = html }) // «html-sink»
  if (ref.current.innerHTML === html) return null
  return <a href="/x"><p dangerouslySetInnerHTML={{ __html: html }} /></a> // «html-sink»
}
`, 'mcp.mts': `
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
const server = new McpServer({ name: 'files' }) // «mcp-server»
server.registerTool('read', {}, async () => {}) // «agent-tool»
` })

listsWhatIsMarked('Python: personal data and jobs', { 'shop/tasks.py': `
import logging, posthog, sentry_sdk
from celery import Celery, shared_task
from django.core.management.base import BaseCommand
logger = logging.getLogger(__name__)
app = Celery()
sentry_sdk.init(dsn=DSN, send_default_pii=True)  # «analytics»
@app.task  # «background-job»
def charge(user, request):
    logger.info("User %s paid", user.email)  # «sensitive-log»
    logger.info(f"got {request.headers}")  # «sensitive-log»
    logger.info("Password reset for user %s, %d tokens", user.id, len(tokens))
    print("new", user.model_dump())  # «sensitive-log»
    math.log(user)
    posthog.capture("paid", {"email": user.email})  # «analytics»
    posthog.capture("paid", {"plan": plan})
@shared_task(bind=True)  # «background-job»
def purge_inactive_users(self): ...  # «data-job»
def export_customer(pk): ...  # «data-job»
def delete_cache(key): ...
class Command(BaseCommand): ...  # «background-job»
`, 'shop/mail.py': `
from ..celeryconf import app
@app.task(retry=3)  # «background-job»
def send(pk): ...
` })

listsWhatIsMarked('TypeScript: personal data and jobs', { 'account.ts': `
import { Worker } from 'bullmq'
import cron from 'node-cron'
export async function deleteAccount(id: string) { // «data-job»
  console.log('Password reset for user', user.id, tokens.length)
  console.log('signed in', user) // «sensitive-log»
  logger.error(\`failed for \${user.email}\`) // «sensitive-log»
  logger.info({ headers: req.headers }, 'request') // «sensitive-log»
  posthog.identify(user.id) // «analytics»
  analytics.track('Paid', { email }) // «analytics»
  analytics.track('Paid', { plan })
}
const exportUsers = async () => {} // «data-job»
new Worker('mail', send) // «background-job»
cron.schedule('0 3 * * *', clean) // «background-job»
`, 'thread.ts': `
new Worker('./render.js')
`, 'Orders.java': `
class Orders {
  void pay(User user) {
    logger.info("paid by {}", user.getEmail()); // «sensitive-log»
    logger.info("user paid");
  }
}
` })

listsWhatIsMarked('other languages, with general patterns', { 'Report.java': `
class Report {
  @GetMapping("/report") // «endpoint»
  String get(String q) {
    Pattern.compile("(a+)+$"); // «regex»
    Runtime.getRuntime().exec("ls " + q); // «shell»
    statement.executeQuery("SELECT * FROM t WHERE x = " + q); // «database»
    new ObjectInputStream(in).readObject(); // «parser parser»
    new FileInputStream(q); // «file»
  }
}
`, 'main.go': `
func main() {
	http.HandleFunc("/run", run) // «endpoint»
	exec.Command("sh", "-c", q).Run() // «shell»
	regexp.MustCompile("^a+$") // «regex»
	db.Query("SELECT * FROM t WHERE x = " + q) // «database»
	http.Get(q) // «http-client»
}
`, 'index.php': `<?php
$q = $_GET['q']; // «endpoint»
unserialize($q); // «parser»
preg_match("/$q/", $x); // «regex»
include $q; // «dynamic-code»
`, 'app/routes.rb': `
get "/run", to: "run#show" # «endpoint»
`, 'bin/deploy': `#!/bin/sh
curl "$1" # «http-client»
eval "$2" # «dynamic-code»
`, 'page.html': `
<p>{{ note|safe }}</p> <!-- «html-sink» -->
` })

test('files that are an item as a whole', async t => {
  const kinds = {
    'ci-workflow': ['.github/workflows/ci.yml', 'actions/setup/action.yml'],
    docker: ['Dockerfile', 'api/Dockerfile.dev', 'docker-compose.yml'],
    'dependency-manifest': ['package.json', 'web/package-lock.json', 'pyproject.toml', 'requirements-dev.txt', 'go.mod'],
    skill: ['.claude/skills/deploy/SKILL.md', '.claude/commands/ship.md'],
    hook: ['.claude/settings.json', 'hooks/hooks.json', '.husky/pre-commit', '.cursor/hooks.json', '.github/hooks/log.json', '.vscode/tasks.json'],
    'mcp-config': ['.mcp.json', '.cursor/mcp.json', '.gemini/settings.json', '.codex/config.toml'],
    'prompt-file': ['app/prompts/support.md', 'bot/system_prompt.txt', 'x/summary.prompty', 'crew/config/agents.yaml'],
    'instruction-file': ['.github/prompts/review.prompt.md', 'CLAUDE.md', 'api/AGENTS.md', '.cursor/rules/style.mdc', '.github/copilot-instructions.md'],
  }
  const files = Object.fromEntries(Object.values(kinds).flat().map(file => [file, '{}\n']))
  const { items } = JSON.parse(await quickScript('inventory.py', [makeRepo(t, { files: { ...files, 'README.md': 'x' } })]))
  const listed = Object.fromEntries(Object.keys(kinds).map(kind =>
    [kind, items.filter(item => item.kind === kind).map(item => item.file).sort()]))
  for (const names of Object.values(kinds)) names.sort()
  assert.deepEqual(listed, kinds)
  assert.equal(items.length, Object.keys(files).length)
})
