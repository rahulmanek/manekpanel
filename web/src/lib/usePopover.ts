import { useCallback, useEffect, useRef, useState } from 'react'

/**
 * Shared state + outside-click / Escape dismissal + viewport edge alignment
 * for dropdowns and calendar popovers.
 */
export function usePopover<T extends HTMLElement = HTMLDivElement>(
  popoverWidthPx: number,
  onClose?: () => void,
) {
  const [open, setOpen] = useState(false)
  const [alignRight, setAlignRight] = useState(false)
  const rootRef = useRef<T | null>(null)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose

  const closePopover = useCallback(() => {
    setOpen(false)
    onCloseRef.current?.()
  }, [])

  const measureAlign = useCallback(() => {
    if (rootRef.current && typeof window !== 'undefined') {
      const rect = rootRef.current.getBoundingClientRect()
      const maxW = Math.min(window.innerWidth * 0.94, popoverWidthPx)
      setAlignRight(rect.left + maxW > window.innerWidth - 16 && rect.right - maxW >= 8)
    }
  }, [popoverWidthPx])

  const openPopover = useCallback(() => {
    measureAlign()
    setOpen(true)
  }, [measureAlign])

  const togglePopover = useCallback(() => {
    setOpen((prev) => {
      if (!prev) {
        measureAlign()
        return true
      }
      onCloseRef.current?.()
      return false
    })
  }, [measureAlign])

  useEffect(() => {
    if (!open) return
    const onDocDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        closePopover()
      }
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') closePopover()
    }
    document.addEventListener('mousedown', onDocDown)
    window.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDocDown)
      window.removeEventListener('keydown', onKey)
    }
  }, [open, closePopover])

  return { open, setOpen, alignRight, rootRef, openPopover, closePopover, togglePopover }
}
