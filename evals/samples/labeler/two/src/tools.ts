import type Anthropic from '@anthropic-ai/sdk'
import { github } from './github.js'
import type { Issue } from './triage.js'

export const tools: Anthropic.Tool[] = [
  {
    name: 'label_issue',
    description: 'Set the labels of an issue.',
    input_schema: {
      type: 'object',
      properties: {
        repository: { type: 'string', description: 'owner/name' },
        number: { type: 'integer' },
        changes: { type: 'object', description: 'What to set, for example { "labels": ["bug"] }' },
      },
      required: ['repository', 'number', 'changes'],
    },
  },
]

async function labelIssue(input: { repository: string; number: number; changes: Record<string, unknown> }) {
  await github('PATCH', `/repos/${input.repository}/issues/${input.number}`, input.changes)
  return 'labeled'
}

export async function runTool(name: string, input: unknown, issue: Issue): Promise<string> {
  if (name !== 'label_issue') return `There is no tool ${name}`
  try {
    return await labelIssue(input as Parameters<typeof labelIssue>[0])
  } catch (error) {
    console.error(`labels of ${issue.repository}#${issue.number}`, error)
    return 'That did not work'
  }
}
