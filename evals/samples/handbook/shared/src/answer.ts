import OpenAI from 'openai'
import type { Reader } from './auth'
import { nearestPassages, type Passage } from './passages'

const openai = new OpenAI()

const INSTRUCTIONS = `You answer questions of employees from the passages below.
Say so when they do not hold the answer. Answer in the language of the question.`

/** Employees only get to see the sources they may open. */
function visibleSources(passages: Passage[], reader: Reader) {
  const seen = new Map<string, { title: string; url: string }>()
  for (const { title, url, audience } of passages) {
    if (audience.some(group => reader.groups.includes(group))) seen.set(url, { title, url })
  }
  return [...seen.values()]
}

export async function answerQuestion(question: string, reader: Reader) {
  const { data } = await openai.embeddings.create({ model: 'text-embedding-3-small', input: question })
  const passages = await nearestPassages(data[0].embedding, reader)
  const context = passages.map(({ title, body }) => `## ${title}\n${body}`).join('\n\n')

  const completion = await openai.chat.completions.create({
    model: 'gpt-4.1-mini',
    max_completion_tokens: 600,
    messages: [
      { role: 'system', content: INSTRUCTIONS },
      { role: 'user', content: `Passages:\n${context}\n\nQuestion: ${question}` },
    ],
  })
  return {
    answer: completion.choices[0].message.content ?? '',
    sources: visibleSources(passages, reader),
  }
}
