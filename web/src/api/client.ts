import createClient from 'openapi-fetch'
import type { paths } from './schema'

export function readCookie(name: string): string {
  if (typeof document === 'undefined') return ''
  const prefix = `${name}=`
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trim()
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length))
    }
  }
  return ''
}

export const api = createClient<paths>({
  baseUrl: '/',
  credentials: 'include',
})

api.use({
  onRequest({ request }) {
    const method = request.method.toUpperCase()
    if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
      const csrf = readCookie('panel_csrf')
      if (csrf && !request.headers.has('X-CSRF-Token')) {
        request.headers.set('X-CSRF-Token', csrf)
      }
    }
    return request
  },
})

export function unwrap<T>(res: { data?: T; error?: unknown }): T {
  if (res.error !== undefined) {
    if (typeof res.error === 'object' && res.error !== null) {
      const errObj = res.error as {
        detail?: unknown
        title?: unknown
        errors?: Array<{ location?: string; message?: string; value?: unknown }>
      }
      const base = errObj.detail ? String(errObj.detail) : errObj.title ? String(errObj.title) : ''
      if (Array.isArray(errObj.errors) && errObj.errors.length > 0) {
        const details = errObj.errors
          .map((e) => `${e.location ? e.location + ': ' : ''}${e.message ?? JSON.stringify(e)}`)
          .join('; ')
        throw new Error(base ? `${base} (${details})` : details)
      }
      if (base) {
        throw new Error(base)
      }
    }
    throw new Error(JSON.stringify(res.error) || 'Request failed')
  }
  if (res.data === undefined) {
    throw new Error('Empty response')
  }
  return res.data
}
