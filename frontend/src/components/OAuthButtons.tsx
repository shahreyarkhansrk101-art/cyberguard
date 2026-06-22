// src/components/OAuthButtons.tsx
'use client'
import { useQuery } from '@tanstack/react-query'
import { authAPI, oauthLoginUrl } from '@/lib/api'

export function OAuthButtons({ label = 'Or continue with' }: { label?: string }) {
  const { data } = useQuery({
    queryKey: ['oauth-providers'],
    queryFn: () => authAPI.oauthProviders().then(r => r.data),
    staleTime: 5 * 60_000,
    retry: false,
  })

  const googleOn   = !!data?.google
  const facebookOn = !!data?.facebook

  if (data && !googleOn && !facebookOn) return null

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-3">
        <div className="flex-1 h-px bg-border" />
        <span className="text-[11px] text-muted uppercase tracking-wide">{label}</span>
        <div className="flex-1 h-px bg-border" />
      </div>
      <div className="grid grid-cols-2 gap-3">
        <a
          href={googleOn ? oauthLoginUrl('google') : undefined}
          aria-disabled={!googleOn}
          title={googleOn ? 'Continue with Google' : 'Google login is not configured on this server'}
          className={`btn-outline w-full justify-center gap-2 ${!googleOn ? 'opacity-40 cursor-not-allowed pointer-events-none' : ''}`}
        >
          <svg width="16" height="16" viewBox="0 0 48 48" aria-hidden="true">
            <path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.9 29.3 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.6 6.1 29.6 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.7-.4-3.5z"/>
            <path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.6 16 18.9 13 24 13c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.6 7.1 29.6 5 24 5c-7.7 0-14.4 4.3-17.7 9.7z"/>
            <path fill="#4CAF50" d="M24 44c5.5 0 10.5-2 14.2-5.4l-6.6-5.6C29.6 35 26.9 36 24 36c-5.3 0-9.7-3.1-11.3-7.5l-6.6 5.1C9.5 39.6 16.2 44 24 44z"/>
            <path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.3-2.3 4.3-4.3 5.7l6.6 5.6C40.9 36.5 44 31 44 24c0-1.3-.1-2.7-.4-3.5z"/>
          </svg>
          Google
        </a>
        <a
          href={facebookOn ? oauthLoginUrl('facebook') : undefined}
          aria-disabled={!facebookOn}
          title={facebookOn ? 'Continue with Facebook' : 'Facebook login is not configured on this server'}
          className={`btn-outline w-full justify-center gap-2 ${!facebookOn ? 'opacity-40 cursor-not-allowed pointer-events-none' : ''}`}
        >
          <svg width="16" height="16" viewBox="0 0 24 24" fill="#1877F2" aria-hidden="true">
            <path d="M22 12c0-5.52-4.48-10-10-10S2 6.48 2 12c0 4.84 3.44 8.87 8 9.8V15H8v-3h2V9.5C10 7.57 11.57 6 13.5 6H16v3h-1.5c-.83 0-1.5.67-1.5 1.5V12h3l-.5 3h-2.5v6.95c5.05-.5 9-4.76 9-9.95z"/>
          </svg>
          Facebook
        </a>
      </div>
    </div>
  )
}
