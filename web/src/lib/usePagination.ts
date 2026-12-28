import { useCallback, useState } from 'react'

/**
 * Shared 1-indexed pagination state hook synced with the standard `<Pagination />` component
 * and backend `{ limit, offset, total }` envelopes. Defaults to 25 rows per page.
 */
export function usePagination(initialPageSize = 25) {
  const [page, setPageState] = useState(1)
  const [pageSize, setPageSizeState] = useState(initialPageSize)

  const setPage = useCallback((nextPage: number) => {
    setPageState(Math.max(1, Math.floor(nextPage)))
  }, [])

  const setPageSize = useCallback((nextSize: number) => {
    setPageSizeState(Math.max(1, Math.floor(nextSize)))
    setPageState(1)
  }, [])

  const resetPage = useCallback(() => {
    setPageState(1)
  }, [])

  const clampToTotal = useCallback(
    (total: number) => {
      const totalPages = Math.max(1, Math.ceil(Math.max(0, total) / Math.max(1, pageSize)))
      setPageState((cur) => (cur > totalPages ? totalPages : cur))
    },
    [pageSize],
  )

  return {
    page,
    pageSize,
    offset: (page - 1) * pageSize,
    setPage,
    setPageSize,
    resetPage,
    clampToTotal,
  }
}
