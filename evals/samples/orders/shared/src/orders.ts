import { Pool } from 'pg'
import type { ListOptions } from './options.js'

const pool = new Pool({ connectionString: process.env.DATABASE_URL })
const PAGE_SIZE = 25

export async function listOrders(shop: number, options: ListOptions) {
  const values: unknown[] = [shop, PAGE_SIZE, (options.page - 1) * PAGE_SIZE]
  let filter = 'o.shop_id = $1'
  if (options.search) {
    values.push(options.search)
    filter += ` AND c.name ILIKE '%' || $${values.length} || '%'`
  }
  // A column name cannot be a parameter. options.sort holds one of the names in SortColumn.
  const { rows } = await pool.query(
    `SELECT o.id, c.name AS customer, o.status, o.total, o.created_at
       FROM orders o JOIN customers c ON c.id = o.customer_id
      WHERE ${filter}
      ORDER BY o.${options.sort} ${options.descending ? 'DESC' : 'ASC'}, o.id
      LIMIT $2 OFFSET $3`,
    values,
  )
  return rows
}
