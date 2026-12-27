import type { NextFunction, Request, Response } from 'express'
import { jwtVerify } from 'jose'

export interface Reader {
  id: string
  language: string
  groups: string[]
}

if (!process.env.SESSION_KEY) throw new Error('SESSION_KEY is not set')
const key = new TextEncoder().encode(process.env.SESSION_KEY)

/** Puts the signed-in employee into res.locals.reader. The groups come from the staff directory at sign-in. */
export async function requireReader(req: Request, res: Response, next: NextFunction) {
  const token = req.headers.authorization?.replace(/^Bearer /, '')
  if (!token) return res.status(401).json({ error: 'Sign in first' })
  try {
    const { payload } = await jwtVerify(token, key, { algorithms: ['HS256'], issuer: 'staff-portal', audience: 'handbook' })
    res.locals.reader = {
      id: String(payload.sub),
      language: payload.language === 'nl' ? 'nl' : 'en',
      groups: Array.isArray(payload.groups) ? payload.groups.map(String) : [],
    } satisfies Reader
  } catch {
    return res.status(401).json({ error: 'Sign in again' })
  }
  next()
}
