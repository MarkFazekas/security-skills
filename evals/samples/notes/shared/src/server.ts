import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js'
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js'
import express from 'express'
import { accountOf, verifier } from './auth.js'
import { addTools } from './tools.js'

const app = express()
app.use(express.json({ limit: '100kb' }))

// Every request stands alone: no session is kept between calls.
app.post('/mcp', requireBearerAuth({ verifier, requiredScopes: ['notes:read'] }), async (req, res) => {
  console.info(`request of ${accountOf(req.auth)} through ${req.auth?.clientId}`)
  const server = new McpServer({ name: 'team-notes', version: '1.4.0' })
  addTools(server)
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined })
  res.on('close', () => {
    transport.close()
    server.close()
  })
  await server.connect(transport)
  await transport.handleRequest(req, res, req.body)
})

app.listen(Number(process.env.PORT ?? 8090))
