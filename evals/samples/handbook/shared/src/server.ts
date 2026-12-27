import express from 'express'
import rateLimit from 'express-rate-limit'
import { answerQuestion } from './answer'
import { requireReader, type Reader } from './auth'

const MAX_QUESTION = 1000
const app = express()
app.use(express.json({ limit: '10kb' }))

app.post(
  '/api/questions',
  requireReader,
  rateLimit({ windowMs: 60_000, limit: 10, keyGenerator: (_req, res) => (res.locals.reader as Reader).id }),
  async (req, res) => {
    const question = typeof req.body?.question === 'string' ? req.body.question.trim() : ''
    if (!question || question.length > MAX_QUESTION) {
      return res.status(400).json({ error: `Ask something in at most ${MAX_QUESTION} characters` })
    }
    try {
      res.json(await answerQuestion(question, res.locals.reader as Reader))
    } catch (error) {
      console.error('question failed', error)
      res.status(502).json({ error: 'No answer right now' })
    }
  },
)

app.listen(Number(process.env.PORT ?? 3000))
