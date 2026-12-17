import React, { useEffect, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Eye, EyeOff, KeyRound, Lock, Mail, ShieldAlert, ShieldCheck, X } from 'lucide-react'
import { api, unwrap } from '@/api/client'
import { BrandMark } from '@/components/BrandMark'

export function AuthGate({
  brandName = 'ManekPanel',
  hostHint = '',
  logoUrl,
}: {
  brandName?: string
  hostHint?: string
  logoUrl?: string
} = {}) {
  const qc = useQueryClient()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [totp, setTotp] = useState('')
  const [show2FA, setShow2FA] = useState(false)
  const [showPassword, setShowPassword] = useState(false)
  const [capsLockOn, setCapsLockOn] = useState(false)
  const [err, setErr] = useState('')
  const [isRateLimited, setIsRateLimited] = useState(false)
  const totpInputRef = useRef<HTMLInputElement | null>(null)

  const hostLabel =
    typeof window !== 'undefined' && window.location.hostname
      ? window.location.hostname
      : hostHint || 'localhost'

  const isHTTPS = typeof window !== 'undefined' && window.location.protocol === 'https:'

  useEffect(() => {
    if (show2FA) {
      totpInputRef.current?.focus()
    }
  }, [show2FA])

  const loginMut = useMutation({
    mutationFn: async () =>
      unwrap(
        await api.POST('/api/v1/auth/login', {
          body: {
            email: email.trim(),
            password,
            totp_code: totp.trim() || undefined,
          },
        }),
      ),
    onSuccess: () => {
      setErr('')
      setIsRateLimited(false)
      void qc.invalidateQueries({ queryKey: ['auth-status'] })
    },
    onError: (e) => {
      const msg = (e as Error).message || 'Invalid credentials or 2FA code.'
      const rateLimited = /too many|rate limit/i.test(msg)
      setIsRateLimited(rateLimited)
      if (/2fa|totp|authenticator/i.test(msg)) {
        setShow2FA(true)
        setTotp('')
      }
      setErr(msg)
    },
  })

  const checkCaps = (e: React.KeyboardEvent<HTMLInputElement>) => {
    setCapsLockOn(e.getModifierState('CapsLock'))
  }

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    loginMut.mutate()
  }

  return (
    <div className="relative min-h-screen flex flex-col items-center justify-center bg-surface text-on-surface instrument-grid px-5 py-10 antialiased overflow-hidden selection:bg-primary selection:text-on-primary">
      {/* Subtle top glow */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-1/3 left-1/2 -translate-x-1/2 -translate-y-1/2 h-[420px] w-[560px] rounded-full bg-primary/[0.05] blur-3xl"
      />

      <div className="relative z-10 w-full max-w-[410px]">
        {/* Brand & Host Header */}
        <div className="mb-5 flex items-center justify-between gap-3 px-0.5">
          <div className="flex items-center gap-2.5 min-w-0">
            <BrandMark className="h-7 w-7 shrink-0 text-on-surface" customLogoUrl={logoUrl} alt={brandName} />
            <span className="truncate text-[15px] font-semibold tracking-tight text-on-surface">
              {brandName}
            </span>
          </div>
          <span className="shrink-0 rounded border border-outline-variant bg-surface-container-low/90 px-2.5 py-1 font-mono text-[11px] text-on-surface-variant">
            {hostLabel}
          </span>
        </div>

        {/* Main Login Card */}
        <main className="relative overflow-hidden rounded-md border border-outline-variant bg-surface-container-low/95 shadow-2xl shadow-black/75 backdrop-blur-sm">
          {/* Corner border accents */}
          <span aria-hidden="true" className="pointer-events-none absolute top-0 left-0 h-2.5 w-2.5 border-t border-l border-primary/70" />
          <span aria-hidden="true" className="pointer-events-none absolute top-0 right-0 h-2.5 w-2.5 border-t border-r border-primary/70" />
          <span aria-hidden="true" className="pointer-events-none absolute bottom-0 left-0 h-2.5 w-2.5 border-b border-l border-primary/40" />
          <span aria-hidden="true" className="pointer-events-none absolute bottom-0 right-0 h-2.5 w-2.5 border-b border-r border-primary/40" />

          <div
            aria-hidden="true"
            className="h-px w-full bg-gradient-to-r from-transparent via-primary/70 to-transparent"
          />

          <div className="p-6 sm:p-7 space-y-5">
            <div className="flex items-center justify-between gap-3">
              <h1 className="text-xl font-semibold tracking-tight text-on-surface">Sign in</h1>
              <span
                title={isHTTPS ? 'Browser connection encrypted over HTTPS' : 'Unencrypted HTTP connection'}
                className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[10px] font-medium ${
                  isHTTPS
                    ? 'border-success/35 bg-success/10 text-success'
                    : 'border-warning/40 bg-warning/10 text-warning'
                }`}
              >
                {isHTTPS ? <ShieldCheck className="h-3 w-3" /> : <ShieldAlert className="h-3 w-3" />}
                {isHTTPS ? 'HTTPS' : 'HTTP'}
              </span>
            </div>

            {err && (
              <div
                role="alert"
                className={`rounded-sm border px-3.5 py-2.5 flex items-center justify-between gap-3 ${
                  isRateLimited
                    ? 'border-warning/60 bg-warning-container text-on-warning-container'
                    : 'border-error/60 bg-error-container text-on-error-container'
                }`}
              >
                <span className="text-xs leading-relaxed">{err}</span>
                <button
                  type="button"
                  onClick={() => {
                    setErr('')
                    setIsRateLimited(false)
                  }}
                  aria-label="Dismiss error"
                  className="shrink-0 opacity-75 hover:opacity-100"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            )}

            <form onSubmit={submit} className="space-y-4">
              <label className="block space-y-1.5">
                <span className="block text-xs font-medium text-on-surface-variant">Email</span>
                <div className="relative flex items-center">
                  <Mail className="pointer-events-none absolute left-3 h-4 w-4 text-outline" />
                  <input
                    type="email"
                    required
                    autoFocus
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder={`admin@${hostLabel}`}
                    className="w-full rounded-sm border border-outline-variant bg-surface-container-lowest py-2.5 pl-9 pr-3 font-mono text-[13px] text-on-surface placeholder:text-outline transition-colors focus:border-primary focus:ring-1 focus:ring-primary/40 focus:outline-none"
                  />
                </div>
              </label>

              <label className="block space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-on-surface-variant">Password</span>
                  {capsLockOn && (
                    <span className="font-mono text-[10px] font-medium text-warning">Caps Lock ON</span>
                  )}
                </div>
                <div className="relative flex items-center">
                  <Lock className="pointer-events-none absolute left-3 h-4 w-4 text-outline" />
                  <input
                    type={showPassword ? 'text' : 'password'}
                    required
                    minLength={8}
                    autoComplete="current-password"
                    value={password}
                    onKeyDown={checkCaps}
                    onKeyUp={checkCaps}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full rounded-sm border border-outline-variant bg-surface-container-lowest py-2.5 pl-9 pr-10 font-mono text-[13px] text-on-surface placeholder:text-outline transition-colors focus:border-primary focus:ring-1 focus:ring-primary/40 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    title={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-3 text-on-surface-variant hover:text-on-surface transition-colors"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </label>

              {!show2FA ? (
                <div className="pt-0.5">
                  <button
                    type="button"
                    onClick={() => setShow2FA(true)}
                    className="inline-flex items-center gap-1.5 text-xs text-on-surface-variant hover:text-primary transition-colors"
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    <span>Have a 2FA code?</span>
                  </button>
                </div>
              ) : (
                <label className="block space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-on-surface-variant">2FA Authenticator Code</span>
                    <button
                      type="button"
                      onClick={() => {
                        setShow2FA(false)
                        setTotp('')
                      }}
                      className="text-[11px] text-on-surface-variant hover:text-on-surface"
                    >
                      Hide
                    </button>
                  </div>
                  <div className="relative flex items-center">
                    <KeyRound className="pointer-events-none absolute left-3 h-4 w-4 text-outline" />
                    <input
                      ref={totpInputRef}
                      type="text"
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      maxLength={6}
                      value={totp}
                      onChange={(e) => setTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      placeholder="000000"
                      className="w-full rounded-sm border border-outline-variant bg-surface-container-lowest py-2.5 pl-9 pr-3 font-mono text-[13px] tracking-[0.25em] tabular-nums text-on-surface placeholder:text-outline transition-colors focus:border-primary focus:ring-1 focus:ring-primary/40 focus:outline-none"
                    />
                  </div>
                </label>
              )}

              <button
                type="submit"
                disabled={loginMut.isPending}
                className="group w-full mt-1 inline-flex items-center justify-center gap-2 rounded-sm bg-primary px-4 py-2.5 text-[13px] font-semibold text-on-primary shadow-md shadow-primary/10 transition-all hover:bg-primary-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary disabled:cursor-not-allowed disabled:opacity-60"
              >
                <span>{loginMut.isPending ? 'Verifying...' : 'Sign in'}</span>
                <ArrowRight
                  className="h-4 w-4 transition-transform group-hover:translate-x-0.5"
                  aria-hidden="true"
                />
              </button>
            </form>
          </div>

          {/* Login card security footer */}
          <div className="border-t border-outline-variant/60 bg-surface-container-lowest/60 px-6 py-2.5 flex items-center justify-between gap-2 font-mono text-[10px] text-outline">
            <span>Rate-limited · Audit logged</span>
            <span>Secure session</span>
          </div>
        </main>
      </div>
    </div>
  )
}
