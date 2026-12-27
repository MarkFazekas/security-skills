import { createHmac, timingSafeEqual } from 'node:crypto'
import express from 'express'
import { triage } from './triage.js'

const secret = process.env.WEBHOOK_SECRET
if (!secret) throw new Error('WEBHOOK_SECRET is not set')

function isSigned(body: Buffer, header: string | undefined) {
  const expected = Buffer.from(`sha256=${createHmac('sha256', secret!).update(body).digest('hex')}`)
  const given = Buffer.from(header ?? '')
  return given.length === expected.length && timingSafeEqual(given, expected)
}

const app = express()

app.post('/webhook', express.raw({ type: 'application/json', limit: '1mb' }), (req, res) => {
  if (!Buffer.isBuffer(req.body) || !isSigned(req.body, req.get('x-hub-signature-256'))) return res.sendStatus(401)
  res.sendStatus(202)
  const event = JSON.parse(req.body.toString('utf8'))
  if (req.get('x-github-event') !== 'issues' || event.action !== 'opened') return
  triage({
    repository: event.repository.full_name,
    number: event.issue.number,
    title: event.issue.title,
    body: (event.issue.body ?? '').slice(0, 12_000),
  }).catch(error => console.error(`issue ${event.issue.number} was not labeled`, error))
})

app.listen(Number(process.env.PORT ?? 8080))
