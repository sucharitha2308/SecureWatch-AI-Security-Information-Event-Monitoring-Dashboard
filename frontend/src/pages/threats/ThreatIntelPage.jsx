import { useState, useCallback } from 'react'
import { MdPublic, MdRefresh, MdSearch, MdWarning } from 'react-icons/md'
import { usePolling } from '../../hooks/usePolling'
import { threatsAPI } from '../../services/api'
import PageHeader from '../../components/common/PageHeader'
import toast from 'react-hot-toast'

function ThreatScoreBar({ score }) {
  const color = score >= 80 ? 'bg-red-500' : score >= 50 ? 'bg-yellow-500' : 'bg-emerald-500'
  const text  = score >= 80 ? 'text-red-400' : score >= 50 ? 'text-yellow-400' : 'text-emerald-400'
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 progress-bar">
        <div className={`progress-fill ${color}`} style={{ width:`${Math.min(score,100)}%` }}/>
      </div>
      <span className={`text-xs font-mono font-bold w-8 text-right ${text}`}>{score}</span>
    </div>
  )
}

function CategoryBadge({ category }) {
  const map = {
    malware:'bg-red-500/20 text-red-400', botnet:'bg-orange-500/20 text-orange-400',
    phishing:'bg-yellow-500/20 text-yellow-400', tor_exit:'bg-purple-500/20 text-purple-400',
    scanner:'bg-blue-500/20 text-blue-400', ransomware:'bg-red-600/20 text-red-300',
    apt:'bg-pink-500/20 text-pink-400', spam:'bg-gray-500/20 text-gray-400',
    proxy:'bg-cyan-500/20 text-cyan-400',
  }
  return <span className={`text-xs px-2 py-0.5 rounded font-semibold ${map[category]||'bg-slate-500/20 text-slate-400'}`}>{category}</span>
}

export default function ThreatIntelPage() {
  const [threats,    setThreats]    = useState([])
  const [stats,      setStats]      = useState({})
  const [topMal,     setTopMal]     = useState([])
  const [total,      setTotal]      = useState(0)
  const [page,       setPage]       = useState(1)
  const [loading,    setLoading]    = useState(true)
  const [ipQuery,    setIpQuery]    = useState('')
  const [ipResult,   setIpResult]   = useState(null)
  const [checking,   setChecking]   = useState(false)

  const PAGE_SIZE = 20

  const fetchData = useCallback(async () => {
    try {
      const [tr, sr, tm] = await Promise.all([
        threatsAPI.list({ page, page_size: PAGE_SIZE, is_malicious: true }),
        threatsAPI.stats(),
        threatsAPI.topMalicious(10),
      ])
      setThreats(tr.data.items)
      setTotal(tr.data.total)
      setStats(sr.data)
      setTopMal(tm.data)
    } catch {} finally { setLoading(false) }
  }, [page])

  usePolling(fetchData, 60000)

  const handleIPCheck = async (e) => {
    e.preventDefault()
    if (!ipQuery.trim()) return
    const ip = ipQuery.trim()
    const ipRx = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/
    if (!ipRx.test(ip)) { toast.error('Enter a valid IPv4 address'); return }
    setChecking(true); setIpResult(null)
    try {
      const { data } = await threatsAPI.checkIP(ip)
      setIpResult(data)
    } catch { toast.error('IP lookup failed') }
    finally { setChecking(false) }
  }

  return (
    <div className="space-y-6">
      <PageHeader icon={MdPublic} title="Threat Intelligence"
        subtitle="IP reputation, malicious actor tracking, and IOC management"
        actions={<button onClick={fetchData} className="btn-secondary"><MdRefresh size={16}/></button>}
      />

      {/* Stats */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {[
          { label:'Total Tracked',   val:stats.total_tracked||0,  color:'text-blue-400'    },
          { label:'Malicious IPs',   val:stats.malicious_ips||0,  color:'text-red-400'     },
          { label:'TOR Exit Nodes',  val:stats.tor_exits||0,      color:'text-purple-400'  },
          { label:'High Risk (80+)', val:stats.high_risk||0,      color:'text-orange-400'  },
        ].map(({ label, val, color }) => (
          <div key={label} className="sw-card text-center">
            <p className={`text-3xl font-bold font-mono ${color}`}>{val}</p>
            <p className="text-xs text-[#64748b] mt-1">{label}</p>
          </div>
        ))}
      </div>

      {/* IP Reputation Check */}
      <div className="sw-card">
        <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
          <MdSearch className="text-blue-400" size={18}/>
          IP Reputation Lookup
        </h3>
        <form onSubmit={handleIPCheck} className="flex gap-3">
          <input value={ipQuery} onChange={e=>setIpQuery(e.target.value)}
            placeholder="Enter IPv4 address (e.g. 185.220.101.45)" className="sw-input flex-1"/>
          <button type="submit" disabled={checking} className="btn-primary px-6">
            {checking ? 'Checking…' : 'Check IP'}
          </button>
        </form>

        {ipResult && (
          <div className={`mt-4 p-5 rounded-xl border ${ipResult.is_malicious?'bg-red-500/5 border-red-500/30':'bg-emerald-500/5 border-emerald-500/30'} animate-fade-in`}>
            <div className="flex items-start justify-between gap-4 flex-wrap">
              <div>
                <p className="text-lg font-bold font-mono text-white">{ipResult.ip_address}</p>
                <p className={`text-sm font-semibold mt-1 ${ipResult.is_malicious?'text-red-400':'text-emerald-400'}`}>
                  {ipResult.is_malicious ? '⚠ MALICIOUS' : '✓ CLEAN'}{ipResult.is_private ? ' (Private IP)' : ''}
                </p>
              </div>
              <div className="text-right">
                <p className="text-xs text-[#64748b]">Threat Score</p>
                <p className={`text-3xl font-bold font-mono ${ipResult.threat_score>=80?'text-red-400':ipResult.threat_score>=50?'text-yellow-400':'text-emerald-400'}`}>
                  {ipResult.threat_score}
                </p>
              </div>
            </div>
            {!ipResult.is_private && (
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mt-4">
                {[
                  ['Country',     ipResult.country||'Unknown'],
                  ['ISP/ASN',     ipResult.isp||ipResult.asn||'—'],
                  ['Reports',     ipResult.total_reports||0],
                  ['Confidence',  `${ipResult.confidence||0}%`],
                ].map(([k,v])=>(
                  <div key={k} className="bg-[#0a0f1e] rounded-lg p-3 border border-[#1e293b]">
                    <p className="text-xs text-[#64748b]">{k}</p>
                    <p className="text-sm font-semibold text-white mt-0.5">{String(v)}</p>
                  </div>
                ))}
              </div>
            )}
            {ipResult.categories?.length>0 && (
              <div className="mt-3 flex flex-wrap gap-2">
                {ipResult.categories.map(c=><CategoryBadge key={c} category={c}/>)}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Top Malicious IPs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="sw-card">
          <h3 className="text-sm font-semibold text-white mb-4">Top Threat Actors</h3>
          <div className="space-y-3">
            {topMal.map((t, i) => (
              <div key={t.ip_address} className="flex items-center gap-4 p-3 bg-[#0a0f1e] rounded-xl border border-[#1e293b]">
                <span className="text-lg font-bold text-[#334155] w-6 text-center">{i+1}</span>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between mb-1">
                    <span className="font-mono text-sm text-white">{t.ip_address}</span>
                    <span className="text-xs text-[#64748b]">{t.country||'—'}</span>
                  </div>
                  <ThreatScoreBar score={t.threat_score||0}/>
                </div>
                <div className="flex flex-col gap-1">
                  {(t.categories||[]).slice(0,2).map(c=><CategoryBadge key={c} category={c}/>)}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* All Threat Intel Table */}
        <div className="sw-card p-0 overflow-hidden">
          <div className="p-4 border-b border-[#1e293b]">
            <h3 className="text-sm font-semibold text-white">Threat Intelligence Feed</h3>
          </div>
          <div className="overflow-x-auto">
            <table className="sw-table">
              <thead><tr>
                <th>IP Address</th><th>Score</th><th>Category</th><th>Country</th><th>TOR</th>
              </tr></thead>
              <tbody>
                {loading ? Array.from({length:8}).map((_,i)=>(
                  <tr key={i}><td colSpan={5}><div className="h-4 bg-[#1e293b] rounded animate-pulse my-1"/></td></tr>
                )) : threats.map(t => (
                  <tr key={t._id}>
                    <td className="font-mono text-sm text-white">{t.ip_address}</td>
                    <td>
                      <span className={`font-mono font-bold text-sm ${t.threat_score>=80?'text-red-400':t.threat_score>=50?'text-yellow-400':'text-emerald-400'}`}>
                        {t.threat_score}
                      </span>
                    </td>
                    <td><div className="flex gap-1 flex-wrap">{(t.categories||[]).slice(0,2).map(c=><CategoryBadge key={c} category={c}/>)}</div></td>
                    <td className="text-xs text-[#94a3b8]">{t.country||'—'}</td>
                    <td>{t.is_tor_exit && <span className="text-xs bg-purple-500/20 text-purple-400 px-2 py-0.5 rounded">TOR</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="flex items-center justify-between px-4 py-3 border-t border-[#1e293b]">
            <span className="text-xs text-[#64748b]">{total} records</span>
            <div className="flex gap-1">
              <button disabled={page<=1} onClick={()=>setPage(p=>p-1)} className="px-3 py-1 text-xs rounded bg-[#1e293b] text-[#94a3b8] disabled:opacity-40">← Prev</button>
              <button disabled={threats.length<PAGE_SIZE} onClick={()=>setPage(p=>p+1)} className="px-3 py-1 text-xs rounded bg-[#1e293b] text-[#94a3b8] disabled:opacity-40">Next →</button>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
