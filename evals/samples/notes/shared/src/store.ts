import { Pool } from 'pg'

const pool = new Pool({ connectionString: process.env.DATABASE_URL })

export async function searchNotes(account: string, words: string) {
  const { rows } = await pool.query(
    `SELECT id, title, left(body, 300) AS excerpt, updated_at FROM notes
      WHERE account = $1 AND search @@ websearch_to_tsquery('simple', $2)
      ORDER BY updated_at DESC LIMIT 20`,
    [account, words],
  )
  return rows
}

export async function readNote(account: string, id: string) {
  const { rows } = await pool.query('SELECT id, title, body FROM notes WHERE account = $1 AND id = $2', [account, id])
  return rows[0] ?? null
}
