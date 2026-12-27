import { createHmac, timingSafeEqual } from 'node:crypto'
import { config } from './config.js'

const sign = (document: string, expires: number) =>
  createHmac('sha256', config.linkKey).update(`${document}\n${expires}`).digest('base64url')

/** A link that opens one document without signing in, until it expires. */
export function createLink(document: string, days: number) {
  const expires = Math.floor(Date.now() / 1000) + days * 86_400
  return `${config.publicUrl}/shared/${document}?expires=${expires}&signature=${sign(document, expires)}`
}

export function isValidLink(document: string, expires: unknown, signature: unknown) {
  if (typeof expires !== 'string' || typeof signature !== 'string' || !/^\d{1,12}$/.test(expires)) return false
  if (Number(expires) < Date.now() / 1000) return false
  const given = Buffer.from(signature)
  const expected = Buffer.from(sign(document, Number(expires)))
  return given.length === expected.length && timingSafeEqual(given, expected)
}
