import express from 'express'
import { listOptions } from './options.js'
import { listOrders } from './orders.js'
import { signedIn } from './session.js'

const app = express()

app.get('/api/orders', signedIn, async (req, res) => {
  const options = listOptions(req.query)
  res.json({ page: options.page, orders: await listOrders(res.locals.shop, options) })
})

app.use((error: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error(error)
  res.status(500).json({ error: 'Something went wrong' })
})

app.listen(Number(process.env.PORT ?? 3000))
