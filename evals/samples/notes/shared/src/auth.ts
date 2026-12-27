import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js'
import { InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js'
import { createRemoteJWKSet, jwtVerify } from 'jose'

const ISSUER = 'https://login.teamnotes.example'
const RESOURCE = 'https://mcp.teamnotes.example/mcp'
const keys = createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks.json`))

/** Checks the access token of a request. */
export const verifier = {
  async verifyAccessToken(token: string): Promise<AuthInfo> {
    try {
      const { payload } = await jwtVerify(token, keys, { issuer: ISSUER, audience: RESOURCE })
      return {
        token,
        clientId: String(payload.client_id ?? ''),
        scopes: String(payload.scope ?? '').split(' '),
        expiresAt: payload.exp,
        extra: { account: payload.sub },
      }
    } catch {
      throw new InvalidTokenError('The access token is not valid')
    }
  },
}

export function accountOf(auth: AuthInfo | undefined): string {
  const account = auth?.extra?.account
  if (typeof account !== 'string' || !account) throw new Error('The request has no account')
  return account
}
