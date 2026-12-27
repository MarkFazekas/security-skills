import type Anthropic from '@anthropic-ai/sdk'
import { github } from './github.js'
import type { Issue } from './triage.js'

const LABELS = ['bug', 'feature', 'question', 'documentation', 'needs-info']

export const tools: Anthropic.Tool[] = [
  {
    name: 'label_issue',
    description: 'Set the labels of the issue.',
    input_schema: {
      type: 'object',
      properties: {
        labels: { type: 'array', items: { type: 'string', enum: LABELS } },
      },
      required: ['labels'],
    },
  },
]

async function labelIssue(input: { labels?: unknown }, issue: Issue) {
  const given = Array.isArray(input.labels) ? input.labels : []
  const labels = LABELS.filter(label => given.includes(label))
  if (!labels.length) return `Choose from ${LABELS.join(', ')}`
  await github('PATCH', `/repos/${issue.repository}/issues/${issue.number}`, { labels })
  return 'labeled'
}

export async function runTool(name: string, input: unknown, issue: Issue): Promise<string> {
  if (name !== 'label_issue') return `There is no tool ${name}`
  try {
    return await labelIssue(input as Parameters<typeof labelIssue>[0], issue)
  } catch (error) {
    console.error(`labels of ${issue.repository}#${issue.number}`, error)
    return 'That did not work'
  }
}
