import { join } from 'node:path'
import express from 'express'
import { config } from './config.js'
import { createLink, isValidLink } from './links.js'
import { ownsDocument, userOf } from './portal.js'

const DOCUMENT = /^[0-9a-f]{32}$/
const app = express()
app.use(express.json({ limit: '5kb' }))

app.post('/links', async (req, res) => {
  const user = await userOf(req)
  if (!user) return res.sendStatus(401)
  const { document, days = 7 } = req.body ?? {}
  if (typeof document !== 'string' || !DOCUMENT.test(document) || !Number.isInteger(days) || days < 1 || days > 30) {
    return res.sendStatus(400)
  }
  if (!(await ownsDocument(user, document))) return res.sendStatus(404)
  res.status(201).json({ link: createLink(document, days) })
})

app.get('/shared/:document', (req, res) => {
  const { document } = req.params
  if (!DOCUMENT.test(document) || !isValidLink(document, req.query.expires, req.query.signature)) return res.sendStatus(404)
  res.set('cache-control', 'private, no-store')
  res.download(join(config.documentFolder, `${document}.pdf`), 'document.pdf')
})

app.listen(config.port)
