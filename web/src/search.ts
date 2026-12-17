import { useEffect, useState } from 'react'
import type { NavTab } from '@/navigation'

export interface DeepFocusPayload {
  tab: NavTab
  subTab?: string
  targetSlug?: string
}

export interface SearchIndexItem {
  id: string
  kind: 'section' | 'setting' | 'subtab'
  tab: NavTab
  subTab?: string
  subTabLabel?: string
  title: string
  subtitle?: string
  targetSlug?: string
}

const DEEP_FOCUS_EVENT = 'panel:deep-focus'
let pendingFocus: (DeepFocusPayload & { ts: number }) | null = null

export function toSearchTargetId(text?: string): string | undefined {
  if (!text) return undefined
  const slug = text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
  return slug || undefined
}

export function scrollAndHighlightTarget(targetSlug?: string): void {
  if (!targetSlug || typeof document === 'undefined') return
  let attempts = 0
  const tryFind = () => {
    attempts++
    const el = document.querySelector(`[data-search-target="${CSS.escape(targetSlug)}"]`) as HTMLElement | null
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'center' })
      el.classList.remove('search-focus-flash')
      void el.offsetWidth
      el.classList.add('search-focus-flash')
      window.setTimeout(() => {
        el.classList.remove('search-focus-flash')
      }, 2400)
      return
    }
    if (attempts < 12) {
      requestAnimationFrame(tryFind)
    }
  }
  requestAnimationFrame(tryFind)
}

export function dispatchDeepNavigate(
  payload: DeepFocusPayload,
  onNavigate: (tab: NavTab) => void,
): void {
  pendingFocus = { ...payload, ts: Date.now() }
  onNavigate(payload.tab)
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent<DeepFocusPayload>(DEEP_FOCUS_EVENT, { detail: payload }))
  }
  if (!payload.subTab && payload.targetSlug) {
    scrollAndHighlightTarget(payload.targetSlug)
  }
}

export function useViewSubTab<T extends string>(tabId: NavTab, initial: T): [T, (next: T) => void] {
  const [value, setValue] = useState<T>(() => {
    if (pendingFocus && pendingFocus.tab === tabId && pendingFocus.subTab && Date.now() - pendingFocus.ts < 3000) {
      return pendingFocus.subTab as T
    }
    return initial
  })

  useEffect(() => {
    if (pendingFocus && pendingFocus.tab === tabId && Date.now() - pendingFocus.ts < 3000) {
      const target = pendingFocus.targetSlug
      const sub = pendingFocus.subTab as T | undefined
      pendingFocus = null
      if (sub) setValue(sub)
      if (target) scrollAndHighlightTarget(target)
    }

    const onDeepFocus = (e: Event) => {
      const detail = (e as CustomEvent<DeepFocusPayload>).detail
      if (!detail || detail.tab !== tabId) return
      pendingFocus = null
      if (detail.subTab) {
        setValue(detail.subTab as T)
      }
      if (detail.targetSlug) {
        scrollAndHighlightTarget(detail.targetSlug)
      }
    }
    window.addEventListener(DEEP_FOCUS_EVENT, onDeepFocus)
    return () => window.removeEventListener(DEEP_FOCUS_EVENT, onDeepFocus)
  }, [tabId])

  return [value, setValue]
}
