import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { z } from 'zod'
import { accountOf } from './auth.js'
import { readNote, searchNotes } from './store.js'

const asText = (value: unknown) => ({ content: [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }] })

export function addTools(server: McpServer) {
  server.registerTool('search_notes', {
    title: 'Search notes',
    description: 'Find notes of the signed-in user by words in the title or text.',
    inputSchema: { words: z.string().min(2).max(200) },
    annotations: { readOnlyHint: true },
  }, async ({ words }, { authInfo }) => asText(await searchNotes(accountOf(authInfo), words)))

  server.registerTool('read_note', {
    title: 'Read a note',
    description: 'Get the full text of one note of the signed-in user.',
    inputSchema: { id: z.string().uuid() },
    annotations: { readOnlyHint: true },
  }, async ({ id }, { authInfo }) => {
    const note = await readNote(accountOf(authInfo), id)
    return note ? asText(note) : { ...asText('There is no such note'), isError: true }
  })
}
