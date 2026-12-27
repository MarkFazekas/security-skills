import type { Request } from 'express'

const SORT_COLUMNS = ['created_at', 'total', 'status'] as const
export type SortColumn = (typeof SORT_COLUMNS)[number]

export interface ListOptions {
  search: string
  sort: SortColumn
  descending: boolean
  page: number
}

const MAX_PAGE = 400

/** Reads the options of a list from the query string, with defaults for what is missing. */
export function listOptions(query: Request['query']): ListOptions {
  const page = Number.parseInt(String(query.page ?? '1'), 10)
  return {
    search: typeof query.search === 'string' ? query.search.trim().slice(0, 100) : '',
    sort: SORT_COLUMNS.find(column => column === query.sort) ?? 'created_at',
    descending: query.order !== 'asc',
    page: Number.isNaN(page) ? 1 : Math.min(Math.max(page, 1), MAX_PAGE),
  }
}
