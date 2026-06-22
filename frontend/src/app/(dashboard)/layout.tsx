'use client'
import { useEffect, useState } from 'react'
import { useRouter, usePathname } from 'next/navigation'
import Link from 'next/link'
import { useAuthStore } from '@/store/auth'
import { useQuery } from '@tanstack/react-query'
import { authAPI } from '@/lib/api'
import { ThemeToggle } from '@/components/ThemeToggle'
import {
  LayoutDashboard, ScanLine, Bug, Radar, Server, FileText,
  BrainCircuit, Satellite, Settings, CreditCard, LogOut, Menu,
  ShieldCheck,
} from 'lucide-react'

const NAV = [
  { href: '/dashboard',        icon: LayoutDashboard, label: 'Dashboard',        code: 'OVR' },
  { href: '/scans',            icon: ScanLine,         label: 'Scans',            code: 'SCN' },
  { href: '/vulnerabilities',  icon: Bug,              label: 'Vulnerabilities',  code: 'VLN' },
  { href: '/network',          icon: Radar,            label: 'Network Scanning', code: 'NET' },
  { href: '/assets',           icon: Server,           label: 'Assets',           code: 'AST' },
  { href: '/reports',          icon: FileText,         label: 'Reports',          code: 'RPT' },
  { href: '/intel',            icon: BrainCircuit,     label: 'Threat Intel',     code: 'TI' },
  { href: '/recon',            icon: Satellite,        label: 'Recon',            code: 'RCN' },
]
const NAV2 = [
  { href: '/settings',         icon: Settings,         label: 'Settings' },
  { href: '/billing',          icon: CreditCard,       label: 'Billing' },
]

const PLAN_COLORS: Record<string,string> = {
  free:'#64748b', professional:'#00d4ff', expert:'#f59e0b'
}

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const router   = useRouter()
  const pathname = usePathname()
  const { user, logout, fetchMe } = useAuthStore()
  const [mobileOpen, setMobileOpen] = useState(false)

  // Fetch user on mount
  const { isError } = useQuery({
    queryKey: ['me'],
    queryFn: () => authAPI.me().then(r => r.data),
    retry: false,
  })

  useEffect(() => {
    if (isError) { router.push('/login') }
  }, [isError, router])

  useEffect(() => {
    if (!localStorage.getItem('cg_access_token')) router.push('/login')
    else fetchMe()
  }, [])

  // Close the mobile sidebar whenever the route changes, so it never
  // stays open over a different page than the one the user navigated to.
  useEffect(() => { setMobileOpen(false) }, [pathname])

  const planColor = PLAN_COLORS[user?.plan || 'free']
  const initials  = user?.username?.[0]?.toUpperCase() || '?'
  const current   = [...NAV, ...NAV2].find(
    ({ href }) => pathname === href || pathname.startsWith(href + '/')
  )
  const CurrentIcon = (current as any)?.icon || LayoutDashboard

  return (
    <div className="flex h-screen overflow-hidden bg-bg">
      {/* Backdrop — mobile/tablet only, closes the sidebar on tap */}
      {mobileOpen && (
        <div className="fixed inset-0 bg-black/50 z-30 lg:hidden" onClick={() => setMobileOpen(false)} />
      )}

      {/* Sidebar — fixed off-canvas on mobile/tablet, always visible on desktop (lg+) */}
      <aside className={`fixed lg:static inset-y-0 left-0 z-40 w-[224px] bg-panel border-r border-border
        flex flex-col flex-shrink-0 transition-transform duration-200
        ${mobileOpen ? 'translate-x-0' : '-translate-x-full'} lg:translate-x-0`}>
        {/* Logo */}
        <div className="px-4 py-4 border-b border-border flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-md bg-bg border border-accent/30 flex items-center justify-center flex-shrink-0">
            <ShieldCheck size={16} className="text-accent" strokeWidth={2.25} />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold tracking-tight truncate brand-text">XSHEHR</div>
            <div className="text-[10px] text-muted mono-label">ENTERPRISE · v2.0</div>
          </div>
          <span className="ml-auto w-1.5 h-1.5 rounded-full bg-green flex-shrink-0" title="System operational" />
        </div>

        {/* Nav */}
        <nav className="flex-1 py-3 px-2 space-y-0.5 overflow-y-auto">
          <p className="text-[10px] font-bold uppercase tracking-widest text-muted px-2.5 pt-1 pb-1.5 mono-label">Platform</p>
          {NAV.map(({ href, icon: Icon, label, code }) => {
            const active = pathname === href || pathname.startsWith(href + '/')
            return (
              <Link key={href} href={href}
                className={`flex items-center gap-2.5 px-2.5 py-2 rounded-md text-[13px] font-medium transition-all relative
                  ${active ? 'bg-accent/10 text-accent' : 'text-muted2 hover:bg-white/[0.04] hover:text-text'}`}>
                {active && <span className="absolute left-0 top-1/2 -translate-y-1/2 w-0.5 h-2/3 bg-accent rounded-r" />}
                <Icon size={15} strokeWidth={2} className="flex-shrink-0" />
                <span className="flex-1">{label}</span>
                <span className="text-[9px] mono-label text-muted2/70">{code}</span>
              </Link>
            )
          })}
          <p className="text-[10px] font-bold uppercase tracking-widest text-muted px-2.5 pt-4 pb-1.5 mono-label">Account</p>
          {NAV2.map(({ href, icon: Icon, label }) => {
            const active = pathname === href
            return (
              <Link key={href} href={href}
                className={`flex items-center gap-2.5 px-2.5 py-2 rounded-md text-[13px] font-medium transition-all
                  ${active ? 'bg-accent/10 text-accent' : 'text-muted2 hover:bg-white/[0.04] hover:text-text'}`}>
                <Icon size={15} strokeWidth={2} className="flex-shrink-0" />
                {label}
              </Link>
            )
          })}
        </nav>

        {/* User footer */}
        <div className="px-3 py-3 border-t border-border">
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded-md flex items-center justify-center text-xs font-bold flex-shrink-0"
              style={{ background: `${user?.avatar_color || '#00d4ff'}20`, color: user?.avatar_color || '#00d4ff', border: `1px solid ${user?.avatar_color || '#00d4ff'}30` }}>
              {initials}
            </div>
            <div className="flex-1 min-w-0">
              <div className="text-xs font-semibold truncate">{user?.username}</div>
              <span className="text-[9px] font-bold px-1.5 py-0.5 rounded mono-label" style={{ background: `${planColor}15`, color: planColor }}>
                {(user?.plan || 'free').toUpperCase()}
              </span>
            </div>
            <button onClick={() => { logout(); router.push('/login') }}
              className="text-muted2 hover:text-red transition-colors p-1.5 rounded-md hover:bg-red/10" title="Sign out">
              <LogOut size={14} strokeWidth={2} />
            </button>
          </div>
        </div>
      </aside>

      {/* Main content */}
      <div className="flex-1 flex flex-col overflow-hidden min-w-0">
        {/* Topbar */}
        <header className="h-12 flex-shrink-0 bg-panel border-b border-border flex items-center justify-between px-3 lg:px-5">
          <div className="flex items-center gap-2 text-sm text-muted min-w-0">
            <button onClick={() => setMobileOpen(true)} className="lg:hidden text-text px-1 flex-shrink-0" aria-label="Open navigation">
              <Menu size={18} strokeWidth={2} />
            </button>
            <CurrentIcon size={15} strokeWidth={2} className="flex-shrink-0 text-muted2" />
            <span className="font-semibold text-text truncate">{current?.label || 'Dashboard'}</span>
          </div>
          <div className="flex items-center gap-1 flex-shrink-0">
            <ThemeToggle />
          </div>
        </header>
        <main className="flex-1 overflow-y-auto p-4 lg:p-7">
          {children}
        </main>
      </div>
    </div>
  )
}
