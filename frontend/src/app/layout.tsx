// src/app/layout.tsx
import type { Metadata } from 'next'
import './globals.css'
import { Providers } from './providers'

export const metadata: Metadata = {
  title: { template: '%s — XSHEHR', default: 'XSHEHR Security Console' },
  description: 'AI-Powered Cyber Defense Platform',
  icons: { icon: '/favicon.ico' },
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Orbitron:wght@600;700;800&display=swap" rel="stylesheet" />
        {/* Set the theme class before paint, so there's no flash of the
            wrong theme while React hydrates. Reads the same localStorage
            key the theme store (zustand persist) writes to; falls back to
            the OS preference for first-time visitors with no saved choice. */}
        <script
          dangerouslySetInnerHTML={{
            __html: `(function(){
              try {
                var raw = localStorage.getItem('cg-theme');
                var t = raw ? JSON.parse(raw).state.theme : null;
                if (t !== 'light' && t !== 'dark') {
                  t = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
                }
                document.documentElement.classList.add(t);
              } catch (e) {
                document.documentElement.classList.add('dark');
              }
            })();`,
          }}
        />
      </head>
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  )
}
