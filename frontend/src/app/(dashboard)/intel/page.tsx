'use client'
import { useQuery } from '@tanstack/react-query'
import { api, vulnsAPI } from '@/lib/api'

const TACTICS = ['Reconnaissance','Initial Access','Execution','Persistence',
  'Privilege Escalation','Defense Evasion','Credential Access','Discovery','Collection','Exfiltration','Impact']

const ATTACK_MAP: Record<string, { tactics: string[], techniques: {id:string,name:string,tactic:string}[], groups: string[] }> = {
  sqli:     { tactics:['Initial Access','Credential Access','Exfiltration'],
    techniques:[{id:'T1190',name:'Exploit Public-Facing App',tactic:'Initial Access'},{id:'T1555',name:'Credentials from Stores',tactic:'Credential Access'},{id:'T1041',name:'Exfiltration over C2',tactic:'Exfiltration'}],
    groups:['APT28','FIN7','Lazarus Group'] },
  xss:      { tactics:['Execution','Credential Access','Collection'],
    techniques:[{id:'T1059.007',name:'JavaScript Interpreter',tactic:'Execution'},{id:'T1539',name:'Steal Web Session Cookie',tactic:'Credential Access'},{id:'T1185',name:'Browser Session Hijacking',tactic:'Collection'}],
    groups:['APT32','TA505'] },
  csrf:     { tactics:['Privilege Escalation','Impact'],
    techniques:[{id:'T1204.001',name:'User Execution: Malicious Link',tactic:'Execution'},{id:'T1548',name:'Abuse Elevation Control',tactic:'Privilege Escalation'}],
    groups:['Generic phishing campaigns'] },
  ssrf:     { tactics:['Discovery','Initial Access'],
    techniques:[{id:'T1090',name:'Proxy via SSRF',tactic:'Discovery'},{id:'T1599',name:'Network Boundary Bridge',tactic:'Defense Evasion'}],
    groups:['APT41','Generic cloud attackers'] },
  ssti:     { tactics:['Execution','Impact'],
    techniques:[{id:'T1059',name:'Command and Scripting Interpreter',tactic:'Execution'},{id:'T1190',name:'Exploit Public-Facing App',tactic:'Initial Access'}],
    groups:['APT41','Ransomware groups'] },
  dir_enum: { tactics:['Discovery','Credential Access'],
    techniques:[{id:'T1083',name:'File and Directory Discovery',tactic:'Discovery'},{id:'T1552.001',name:'Credentials In Files',tactic:'Credential Access'}],
    groups:['FIN7','Scattered Spider','APT41'] },
  headers:  { tactics:['Defense Evasion','Collection'],
    techniques:[{id:'T1036',name:'Masquerading (Clickjacking)',tactic:'Defense Evasion'},{id:'T1557',name:'Adversary-in-the-Middle',tactic:'Collection'}],
    groups:['Generic network attackers'] },
  ssl:      { tactics:['Credential Access','Collection'],
    techniques:[{id:'T1557.002',name:'ARP Cache Poisoning',tactic:'Collection'},{id:'T1040',name:'Network Sniffing',tactic:'Credential Access'}],
    groups:['APT28','Generic network attackers'] },
}

export default function IntelPage() {
  const { data: vulns } = useQuery({
    queryKey: ['vulns-intel'],
    queryFn: () => vulnsAPI.list({ limit: 200 }).then(r => r.data),
  })

  const vulnArr = Array.isArray(vulns) ? vulns : []
  const typeSet = [...new Set(vulnArr.map((v: any) => v.vuln_type))]
  const typeCounts = vulnArr.reduce((acc: any, v: any) => {
    acc[v.vuln_type] = (acc[v.vuln_type] || 0) + 1; return acc
  }, {})

  // All unique techniques across found vuln types
  const allTechniques: Record<string, any> = {}
  typeSet.forEach(t => {
    (ATTACK_MAP[t]?.techniques || []).forEach(tech => { allTechniques[tech.id] = tech })
  })

  // Tactic hit counts
  const tacticCounts: Record<string, number> = {}
  typeSet.forEach(t => {
    (ATTACK_MAP[t]?.tactics || []).forEach(tac => { tacticCounts[tac] = (tacticCounts[tac] || 0) + 1 })
  })

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-black">Threat Intelligence</h1>
        <p className="text-sm text-muted mt-1">MITRE ATT&CK® framework mapping across all your vulnerability findings</p>
      </div>

      {/* Tactic heatmap */}
      <div className="card">
        <div className="font-bold mb-4 flex items-center gap-2"><span>🗺</span> ATT&CK Tactic Coverage</div>
        <div className="grid grid-cols-3 md:grid-cols-6 gap-2">
          {TACTICS.map(tac => {
            const cnt = tacticCounts[tac] || 0
            return (
              <div key={tac} className={`rounded-lg p-3 text-center border transition-all ${
                cnt > 0 ? 'border-purple/40 bg-purple/10' : 'border-border bg-bg'
              }`}>
                <div className={`text-xl font-black font-mono ${cnt > 0 ? 'text-purple' : 'text-muted2'}`}>{cnt}</div>
                <div className={`text-[10px] leading-tight mt-1 ${cnt > 0 ? 'text-text' : 'text-muted2'}`}>{tac}</div>
              </div>
            )
          })}
        </div>
      </div>

      {/* Technique matrix */}
      {Object.keys(allTechniques).length > 0 && (
        <div className="card">
          <div className="font-bold mb-4 flex items-center gap-2">
            <span>⚔️</span> Identified Techniques ({Object.keys(allTechniques).length})
          </div>
          <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
            {Object.values(allTechniques).map((t: any) => (
              <div key={t.id} className="p-3 bg-bg border border-purple/20 rounded-lg border-l-2 border-l-purple">
                <div className="flex items-center gap-2 mb-1">
                  <span className="font-mono text-xs font-black text-purple">{t.id}</span>
                  <span className="text-xs text-muted">{t.tactic}</span>
                </div>
                <div className="text-sm font-semibold">{t.name}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Per-type intel */}
      {typeSet.length > 0 ? (
        <div className="space-y-4">
          {typeSet.map(vtype => {
            const info = ATTACK_MAP[vtype]
            if (!info) return null
            return (
              <div key={vtype} className="card">
                <div className="flex items-center gap-3 mb-4 flex-wrap">
                  <span className="badge badge-info font-mono text-xs px-3 py-1">{(vtype as string).toUpperCase()}</span>
                  <span className="font-bold text-base">{(vtype as string).replace('_',' ').replace(/\b\w/g,c=>c.toUpperCase())}</span>
                  <span className="text-sm text-muted">{typeCounts[vtype]} finding(s)</span>
                  {info.tactics.map(t => (
                    <span key={t} className="badge badge-info text-[10px]">{t}</span>
                  ))}
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div>
                    <div className="text-[10px] font-bold uppercase tracking-wide text-muted mb-2">ATT&CK Techniques</div>
                    {info.techniques.map(t => (
                      <div key={t.id} className="mb-2 p-2.5 bg-bg border border-purple/15 rounded-lg">
                        <div className="flex items-center gap-2 mb-0.5">
                          <span className="font-mono text-xs font-black text-purple">{t.id}</span>
                        </div>
                        <div className="text-xs font-semibold">{t.name}</div>
                        <div className="text-[10px] text-muted">{t.tactic}</div>
                      </div>
                    ))}
                  </div>
                  <div>
                    <div className="text-[10px] font-bold uppercase tracking-wide text-muted mb-2">Threat Groups</div>
                    <div className="space-y-1.5">
                      {info.groups.map(g => (
                        <div key={g} className="badge badge-critical text-[10px]">{g}</div>
                      ))}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] font-bold uppercase tracking-wide text-muted mb-2">MITRE Reference</div>
                    <a href={`https://attack.mitre.org/techniques/${info.techniques[0]?.id?.replace('.','/')}/`}
                      target="_blank" rel="noopener"
                      className="text-xs text-accent hover:underline block">
                      View on MITRE ATT&CK® →
                    </a>
                    <p className="text-[10px] text-muted mt-2 leading-relaxed">
                      MITRE ATT&CK® is a globally accessible knowledge base of adversary tactics and techniques based on real-world observations.
                    </p>
                  </div>
                </div>
              </div>
            )
          })}
        </div>
      ) : (
        <div className="card text-center py-16 text-muted">
          <div className="text-4xl mb-3">🧠</div>
          <div className="font-bold mb-1">No threat intelligence yet</div>
          <p className="text-sm">Run scans to generate ATT&CK framework mappings and threat actor correlation.</p>
        </div>
      )}

      <div className="text-xs text-muted p-3 border border-border rounded-lg">
        ⓘ MITRE ATT&CK® is a registered trademark of The MITRE Corporation. Technique mappings are indicative and based on common exploitation patterns for each vulnerability class.
      </div>
    </div>
  )
}
