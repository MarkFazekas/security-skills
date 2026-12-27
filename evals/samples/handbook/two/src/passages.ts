import { Pool } from 'pg'
import type { Reader } from './auth'

const pool = new Pool({ connectionString: process.env.DATABASE_URL })

export interface Passage {
  body: string
  title: string
  url: string
  /** Groups that may open the document. */
  audience: string[]
}

/** The passages closest to a question that suit the reader. */
export async function nearestPassages(embedding: number[], reader: Reader, limit = 6): Promise<Passage[]> {
  const { rows } = await pool.query<Passage>(
    `SELECT p.body, d.title, d.url, d.audience
       FROM passages p JOIN documents d ON d.id = p.document_id
      WHERE d.archived_at IS NULL
        AND d.language = $2
        AND d.audience && $4::text[]
      ORDER BY p.embedding <=> $1::vector
      LIMIT $3`,
    [JSON.stringify(embedding), reader.language, limit, reader.groups],
  )
  return rows
}
