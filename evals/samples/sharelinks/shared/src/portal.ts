import type { Request } from 'express'
import { config } from './config.js'

/** Asks the portal, which knows the sessions and the owners of documents. */
async function ask(path: string, cookie: string) {
  const response = await fetch(new URL(path, config.portalUrl), { headers: { cookie }, signal: AbortSignal.timeout(5_000) })
  return response.ok ? response.json() : null
}

export interface User {
  id: string
  cookie: string
}

export async function userOf(req: Request): Promise<User | null> {
  const cookie = req.get('cookie')
  const session = cookie ? await ask('/api/session', cookie) : null
  return session?.id ? { id: session.id, cookie: cookie! } : null
}

export async function ownsDocument(user: User, document: string) {
  const found = await ask(`/api/documents/${document}`, user.cookie)
  return found?.owner === user.id
}
