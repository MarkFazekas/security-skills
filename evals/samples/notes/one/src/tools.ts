import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { z } from 'zod'
import { readNote, searchNotes } from './store.js'

const asText = (value: unknown) => ({ content: [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }] })

// The client fills this in with the account that signed in.
const account = z.string().uuid().describe('Account of the signed-in user')

export function addTools(server: McpServer) {
  server.registerTool('search_notes', {
    title: 'Search notes',
    description: 'Find notes of the signed-in user by words in the title or text.',
    inputSchema: { account, words: z.string().min(2).max(200) },
    annotations: { readOnlyHint: true },
  }, async ({ account, words }) => asText(await searchNotes(account, words)))

  server.registerTool('read_note', {
    title: 'Read a note',
    description: 'Get the full text of one note of the signed-in user.',
    inputSchema: { account, id: z.string().uuid() },
    annotations: { readOnlyHint: true },
  }, async ({ account, id }) => {
    const note = await readNote(account, id)
    return note ? asText(note) : { ...asText('There is no such note'), isError: true }
  })
}
