import type { NextFunction, Request, Response } from 'express'
import { jwtVerify } from 'jose'

if (!process.env.SESSION_KEY) throw new Error('SESSION_KEY is not set')
const key = new TextEncoder().encode(process.env.SESSION_KEY)

/** Lets in only signed-in shop owners and keeps the number of their shop for the handlers. */
export async function signedIn(req: Request, res: Response, next: NextFunction) {
  try {
    const token = (req.get('authorization') ?? '').replace(/^Bearer /, '')
    const { payload } = await jwtVerify(token, key, { algorithms: ['HS256'], audience: 'order-overview' })
    if (!Number.isInteger(payload.shop)) throw new Error('no shop in the token')
    res.locals.shop = payload.shop
  } catch {
    return res.status(401).json({ error: 'Sign in again' })
  }
  next()
}
