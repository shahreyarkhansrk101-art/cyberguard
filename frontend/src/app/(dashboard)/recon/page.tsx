'use client'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { intelAPI, assetsAPI } from '@/lib/api'
import { WorldMap, MapPoint } from '@/components/WorldMap'
import { toast } from 'sonner'

const COUNTRIES = [
  ['', 'Any country'],
  ['US', 'United States'], ['GB', 'United Kingdom'], ['PK', 'Pakistan'],
  ['AE', 'United Arab Emirates'], ['IN', 'India'], ['DE', 'Germany'],
  ['FR', 'France'], ['CN', 'China'], ['RU', 'Russia'], ['BR', 'Brazil'],
  ['CA', 'Canada'], ['AU', 'Australia'], ['JP', 'Japan'], ['SG', 'Singapore'],
]

const COMMON_PORTS = [
  ['', 'Any port'], ['21','21 · FTP'], ['22','22 · SSH'], ['23','23 · Telnet'],
  ['25','25 · SMTP'], ['80','80 · HTTP'], ['443','443 · HTTPS'],
  ['3306','3306 · MySQL'], ['3389','3389 · RDP'], ['5432','5432 · PostgreSQL'],
  ['6379','6379 · Redis'], ['8080','8080 · HTTP-alt'], ['27017','27017 · MongoDB'],
]

function IPLookupPanel() {
  const [ip, setIp]   = useState('')
  const [lookupIp, setLookupIp] = useState<string | null>(null)

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['shodan-host', lookupIp],
    queryFn: () => intelAPI.shodanHost(lookupIp as string).then(r => r.data),
    enabled: !!lookupIp,
    retry: false,
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const v = ip.trim()
    if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(v)) {
      toast.error('Enter a valid IPv4 address, e.g. 8.8.8.8')
      return
    }
    setLookupIp(v)
  }

  return (
    <div className="card space-y-4">
      <div className="font-bold flex items-center gap-2"><span>📡</span> Single Host Lookup</div>
      <form onSubmit={submit} className="flex gap-2">
        <input
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          placeholder="e.g. 8.8.8.8"
          className="input flex-1"
        />
        <button type="submit" disabled={isLoading} className="btn-primary disabled:opacity-50">
          {isLoading ? 'Looking up…' : 'Lookup'}
        </button>
      </form>

      {isError && (
        <div className="text-sm text-red bg-red/10 border border-red/20 rounded-lg p-3">
          {(error as any)?.response?.data?.detail || (error as any)?.response?.data?.message || 'Lookup failed.'}
        </div>
      )}

      {data && !data.ok && (
        <div className="text-sm text-yellow bg-yellow/10 border border-yellow/20 rounded-lg p-3">{data.message}</div>
      )}

      {data?.ok && (
        <div className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-sm">
            <div><div className="label">IP</div><div className="font-mono">{data.ip}</div></div>
            <div><div className="label">Organization</div><div>{data.org || '—'}</div></div>
            <div><div className="label">ISP</div><div>{data.isp || '—'}</div></div>
            <div><div className="label">Country</div><div>{data.country || '—'}</div></div>
            <div><div className="label">Region</div><div>{data.region || '—'}</div></div>
            <div><div className="label">City</div><div>{data.city || '—'}</div></div>
          </div>

          {data.ports?.length > 0 && (
            <div>
              <div className="label mb-1.5">Open Ports ({data.ports.length})</div>
              <div className="flex gap-1.5 flex-wrap">
                {data.ports.map((p: number) => (
                  <span key={p} className="badge badge-info font-mono text-xs">{p}</span>
                ))}
              </div>
            </div>
          )}

          {data.vulns?.length > 0 && (
            <div>
              <div className="label mb-1.5 text-red">Known CVEs ({data.vulns.length})</div>
              <div className="flex gap-1.5 flex-wrap">
                {data.vulns.map((v: string) => (
                  <span key={v} className="badge badge-critical font-mono text-xs">{v}</span>
                ))}
              </div>
            </div>
          )}

          {data.services?.length > 0 && (
            <div>
              <div className="label mb-1.5">Services</div>
              <div className="space-y-1.5">
                {data.services.map((s: any, i: number) => (
                  <div key={i} className="flex items-center gap-2 text-xs bg-bg border border-border rounded-lg p-2">
                    <span className="badge badge-info font-mono">{s.port}/{s.transport}</span>
                    <span className="text-muted">{s.product || 'unknown service'} {s.version || ''}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {data.latitude != null && (
            <WorldMap height={260} points={[{
              id: data.ip, lat: data.latitude, lng: data.longitude,
              label: `${data.ip} — ${data.city || data.country || ''}`, color: '#00d4ff',
            }]} />
          )}
        </div>
      )}
    </div>
  )
}

function SubdomainEnumPanel() {
  const [domain, setDomain] = useState('')
  const [activeDomain, setActiveDomain] = useState<string | null>(null)
  const [importing, setImporting] = useState(false)

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['subdomain-enum', activeDomain],
    queryFn: () => intelAPI.subdomains(activeDomain as string).then(r => r.data),
    enabled: !!activeDomain,
    retry: false,
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const v = domain.trim().toLowerCase()
    if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(v)) {
      toast.error('Enter a valid root domain, e.g. example.com')
      return
    }
    setActiveDomain(v)
  }

  const addToAssets = async () => {
    if (!data?.subdomains?.length) return
    setImporting(true)
    try {
      const { data: result } = await assetsAPI.bulkImport({
        asset_type: 'domain',
        values: data.subdomains.map((s: any) => s.subdomain),
        criticality: 'medium',
        tags: ['recon-discovered'],
      })
      toast.success(`Added ${result.created} new asset${result.created !== 1 ? 's' : ''}${result.skipped ? ` (${result.skipped} already tracked)` : ''}`)
    } catch (e: any) {
      toast.error(e?.response?.data?.detail || 'Failed to import assets')
    } finally {
      setImporting(false)
    }
  }

  return (
    <div className="card space-y-4">
      <div className="font-bold flex items-center gap-2"><span>🌐</span> Subdomain Enumeration</div>
      <p className="text-xs text-muted">
        Resolves a wordlist of common subdomain names against a root domain (standard DNS recon — the same technique Amass/Sublist3r use).
      </p>
      <form onSubmit={submit} className="flex gap-2">
        <input
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          placeholder="e.g. example.com"
          className="input flex-1"
        />
        <button type="submit" disabled={isLoading} className="btn-primary disabled:opacity-50">
          {isLoading ? 'Scanning…' : 'Enumerate'}
        </button>
      </form>

      {isError && (
        <div className="text-sm text-red bg-red/10 border border-red/20 rounded-lg p-3">
          {(error as any)?.response?.data?.detail || 'Lookup failed.'}
        </div>
      )}

      {data && (
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <p className="text-xs text-muted font-mono">
              Checked {data.checked} candidates · {data.found} live subdomain{data.found !== 1 ? 's' : ''}
            </p>
            {data.subdomains.length > 0 && (
              <button onClick={addToAssets} disabled={importing} className="btn-outline btn-sm disabled:opacity-50">
                {importing ? 'Adding…' : '＋ Add to Assets'}
              </button>
            )}
          </div>
          {data.subdomains.length === 0 ? (
            <div className="text-center py-6 text-muted text-sm">No subdomains responded from the default wordlist.</div>
          ) : (
            <div className="space-y-1.5 max-h-72 overflow-y-auto">
              {data.subdomains.map((s: any) => (
                <div key={s.subdomain} className="flex items-center justify-between text-xs bg-bg border border-border rounded-lg p-2">
                  <span className="font-mono font-bold text-accent">{s.subdomain}</span>
                  <span className="text-muted font-mono">{s.ips.join(', ')}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export default function ReconPage() {
  const [filters, setFilters] = useState({ q: '', country: '', region: '', city: '', port: '', org: '' })
  const [activeQuery, setActiveQuery] = useState<typeof filters | null>(null)
  const [selected, setSelected] = useState<MapPoint | null>(null)

  const { data: status } = useQuery({
    queryKey: ['shodan-status'],
    queryFn: () => intelAPI.shodanStatus().then(r => r.data),
  })

  const { data, isLoading, isFetching } = useQuery({
    queryKey: ['shodan-search', activeQuery],
    queryFn: () => intelAPI.shodanSearch({
      q: activeQuery!.q || undefined,
      country: activeQuery!.country || undefined,
      region: activeQuery!.region || undefined,
      city: activeQuery!.city || undefined,
      port: activeQuery!.port || undefined,
      org: activeQuery!.org || undefined,
    }).then(r => r.data),
    enabled: !!activeQuery,
    retry: false,
  })

  const results = data?.results || []
  const points: MapPoint[] = results.map((r: any) => ({
    id: `${r.ip}:${r.port}`, lat: r.latitude, lng: r.longitude,
    label: `${r.ip}:${r.port} — ${r.org || 'Unknown org'} (${r.city || r.country || ''})`,
    color: '#7c3aed',
  }))

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!Object.values(filters).some(v => v.trim())) {
      toast.error('Enter a search term or pick at least one filter.')
      return
    }
    setSelected(null)
    setActiveQuery({ ...filters })
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-black flex items-center gap-2">
          <span>🛰</span> Internet Recon
        </h1>
        <p className="text-sm text-muted mt-0.5">
          Find internet-connected devices, open ports, and IPs by location — powered by Shodan
        </p>
      </div>

      {status && !status.configured && (
        <div className="flex items-center gap-3 p-4 rounded-xl border border-yellow/30 bg-yellow/5">
          <span className="text-2xl">🔑</span>
          <div className="flex-1">
            <div className="font-bold">Shodan isn't configured yet</div>
            <div className="text-sm text-muted">
              Add <code className="font-mono text-xs bg-bg px-1.5 py-0.5 rounded">SHODAN_API_KEY</code> to your <code className="font-mono text-xs bg-bg px-1.5 py-0.5 rounded">.env</code> file
              and restart the API to enable internet-wide search and host lookups. Get a key at{' '}
              <a href="https://account.shodan.io" target="_blank" rel="noopener" className="text-accent hover:underline">account.shodan.io</a>.
            </div>
          </div>
        </div>
      )}

      {/* Search filters */}
      <form onSubmit={submit} className="card space-y-3">
        <div className="font-bold flex items-center gap-2"><span>⌕</span> Search by Location, Port & Term</div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="label">Free-text term</label>
            <input
              value={filters.q}
              onChange={(e) => setFilters(f => ({ ...f, q: e.target.value }))}
              placeholder="e.g. nginx, webcam, default password"
              className="input"
            />
          </div>
          <div>
            <label className="label">Country</label>
            <select value={filters.country} onChange={(e) => setFilters(f => ({ ...f, country: e.target.value }))} className="input">
              {COUNTRIES.map(([code, name]) => <option key={code} value={code}>{name}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Province / Region / State</label>
            <input
              value={filters.region}
              onChange={(e) => setFilters(f => ({ ...f, region: e.target.value }))}
              placeholder="e.g. CA, Punjab, Ontario"
              className="input"
            />
          </div>
          <div>
            <label className="label">City</label>
            <input
              value={filters.city}
              onChange={(e) => setFilters(f => ({ ...f, city: e.target.value }))}
              placeholder="e.g. Karachi, London"
              className="input"
            />
          </div>
          <div>
            <label className="label">Port</label>
            <select value={filters.port} onChange={(e) => setFilters(f => ({ ...f, port: e.target.value }))} className="input">
              {COMMON_PORTS.map(([p, l]) => <option key={p} value={p}>{l}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Organization</label>
            <input
              value={filters.org}
              onChange={(e) => setFilters(f => ({ ...f, org: e.target.value }))}
              placeholder="e.g. Amazon, DigitalOcean"
              className="input"
            />
          </div>
        </div>
        <button type="submit" disabled={isFetching} className="btn-primary disabled:opacity-50">
          {isFetching ? 'Searching…' : '🔍 Search Shodan'}
        </button>
      </form>

      {/* Results */}
      {activeQuery && (
        <>
          {isLoading ? (
            <div className="card"><div className="skeleton h-48 w-full" /></div>
          ) : data && !data.ok ? (
            <div className="card text-sm text-yellow bg-yellow/5 border-yellow/20">{data.message}</div>
          ) : (
            <>
              <div className="flex items-center justify-between">
                <p className="text-xs text-muted font-mono">
                  {results.length} mappable result{results.length !== 1 ? 's' : ''}
                  {data?.total ? ` of ${data.total.toLocaleString()} total matches` : ''}
                </p>
              </div>

              <div className="grid md:grid-cols-3 gap-4">
                <div className="col-span-2">
                  <WorldMap points={points} onPointClick={setSelected} />
                </div>
                <div className="card !p-3 max-h-[420px] overflow-y-auto space-y-2">
                  {results.length === 0 ? (
                    <div className="text-center py-10 text-muted text-sm">No geolocated matches for this query.</div>
                  ) : results.map((r: any) => (
                    <button
                      key={`${r.ip}:${r.port}`}
                      onClick={() => setSelected({ id: `${r.ip}:${r.port}`, lat: r.latitude, lng: r.longitude, label: r.ip })}
                      className="w-full text-left p-2.5 rounded-lg border border-border hover:border-purple/40 hover:bg-purple/5 transition-colors"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-xs font-bold text-purple">{r.ip}:{r.port}</span>
                        <span className="badge badge-info text-[10px]">{r.transport || 'tcp'}</span>
                      </div>
                      <div className="text-xs text-muted mt-1 truncate">{r.org || 'Unknown organization'}</div>
                      <div className="text-[10px] text-muted mt-0.5">{[r.city, r.region, r.country].filter(Boolean).join(', ') || 'Unknown location'}</div>
                    </button>
                  ))}
                </div>
              </div>

              {selected && (
                <div className="card !p-3 text-sm flex items-center gap-3">
                  <span className="text-accent">📍</span>
                  <span className="font-mono">{selected.label}</span>
                </div>
              )}
            </>
          )}
        </>
      )}

      <div className="grid grid-cols-2 gap-4">
        <IPLookupPanel />
        <SubdomainEnumPanel />
      </div>
    </div>
  )
}
