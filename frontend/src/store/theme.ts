// src/store/theme.ts
import { create } from 'zustand'
import { persist } from 'zustand/middleware'

export type Theme = 'dark' | 'light'

interface ThemeState {
  theme: Theme
  setTheme: (t: Theme) => void
  toggleTheme: () => void
}

function getInitialTheme(): Theme {
  if (typeof document === 'undefined') return 'dark'
  // The inline script in layout.tsx already set this class before hydration
  // (from the persisted choice, or prefers-color-scheme for first-time
  // visitors). Read it back rather than hardcoding 'dark', so rehydrating
  // this store can never silently disagree with what's already painted.
  return document.documentElement.classList.contains('light') ? 'light' : 'dark'
}

function applyTheme(t: Theme) {
  if (typeof document === 'undefined') return
  const root = document.documentElement
  root.classList.remove('dark', 'light')
  root.classList.add(t)
}

export const useThemeStore = create<ThemeState>()(
  persist(
    (set, get) => ({
      theme: getInitialTheme(),

      setTheme: (t) => {
        applyTheme(t)
        set({ theme: t })
      },

      toggleTheme: () => {
        const next: Theme = get().theme === 'dark' ? 'light' : 'dark'
        get().setTheme(next)
      },
    }),
    {
      name: 'cg-theme',
      // Re-apply the persisted theme class once the store rehydrates from
      // localStorage (covers client-side navigations after the initial,
      // pre-hydration class set by the inline script in layout.tsx). Only
      // a *previously saved* choice should ever override the DOM here —
      // see getInitialTheme() above for why the in-memory default can't.
      onRehydrateStorage: () => (state) => {
        if (state) applyTheme(state.theme)
      },
    }
  )
)
