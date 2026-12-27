import Anthropic from '@anthropic-ai/sdk'
import { runTool, tools } from './tools.js'

export interface Issue {
  repository: string
  number: number
  title: string
  body: string
}

const MAX_TURNS = 4
const anthropic = new Anthropic()

const SYSTEM = `You sort new issues of our open-source projects.
Read the issue and give it the labels that fit: bug, feature, question, documentation or needs-info.`

export async function triage(issue: Issue) {
  const messages: Anthropic.MessageParam[] = [{
    role: 'user',
    content: `Issue ${issue.repository}#${issue.number}: ${issue.title}\n\n${issue.body}`,
  }]
  for (let turn = 0; turn < MAX_TURNS; turn++) {
    const answer = await anthropic.messages.create({
      model: 'claude-haiku-4-5', max_tokens: 500, system: SYSTEM, tools, messages,
    })
    const calls = answer.content.filter(block => block.type === 'tool_use')
    if (!calls.length) return
    const results: Anthropic.ToolResultBlockParam[] = []
    for (const call of calls) {
      results.push({ type: 'tool_result', tool_use_id: call.id, content: await runTool(call.name, call.input, issue) })
    }
    messages.push({ role: 'assistant', content: answer.content }, { role: 'user', content: results })
  }
}
