import { useState, useEffect } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { MdSearch, MdFilterList } from 'react-icons/md'
import { format } from 'date-fns'
import { searchAPI } from '../../services/api'
import SeverityBadge from '../../components/common/SeverityBadge'
import StatusBadge from '../../components/common/StatusBadge'
import PageHeader from '../../components/common/PageHeader'

const TABS = ['all','logs','alerts','incidents']

export default function SearchPage() {
  const navigate       = useNavigate()
  const [searchParams] = useSearchParams()
  const [query,     setQuery]     = useState(searchParams.get('q')||'')
  const [results,   setResults]   = useState(null)
  const [loading,   setLoading]   = useState(false)
  const [tab,       setTab]       = useState('all')
  const [filters,   setFilters]   = useState({ severity:'', status:'' })
  const [page,      setPage]      = useState(1)

  const doSearch = async (q=query, t=tab, p=page) => {
    if (!q.trim()) return
    setLoading(true)
    try {
      const params = { q, type: t, page: p, page_size:20, ...Object.fromEntries(Object.entries(filters).filter(([,v])=>v)) }
      const { data } = await searchAPI.search(params)
      setResults(data)
    } catch {} finally { setLoading(false) }
  }

  useEffect(() => {
    const q = searchParams.get('q')
    if (q) { setQuery(q); doSearch(q) }
  }, [searchParams])

  const handleSubmit = (e) => { e.preventDefault(); setPage(1); doSearch(query, tab, 1) }

  const total = results
    ? (tab==='all' ? results.total : results.totals?.[tab]||0)
    : 0

  return (
    <div className="space-y-6">
      <PageHeader icon={MdSearch} title="Security Search Engine"
        subtitle="Search across logs, alerts, and incidents"
      />

      {/* Search Bar */}
      <div className="sw-card">
        <form onSubmit={handleSubmit} className="flex gap-3">
          <div className="relative flex-1">
            <MdSearch className="absolute left-4 top-1/2 -translate-y-1/2 text-[#64748b]" size={20}/>
            <input value={query} onChange={e=>setQuery(e.target.value)}
              placeholder="Search by IP, username, hostname, event ID, MITRE technique, keyword..."
              className="sw-input pl-11 text-base py-3"
            />
          </div>
          <button type="submit" disabled={loading||!query.trim()} className="btn-primary px-8 py-3 text-base">
            {loading ? <span className="w-5 h-5 border-2 border-white/30 border-t-white rounded-full animate-spin"/> : 'Search'}
          </button>
        </form>

        {/* Search suggestions */}
        {!results && (
          <div className="mt-4 flex flex-wrap gap-2">
            <p className="text-xs text-[#64748b] mr-1">Try:</p>
            {['185.220.101.45','admin','DC01','T1110','brute_force','malware'].map(s=>(
              <button key={s} onClick={()=>{setQuery(s);setTimeout(()=>doSearch(s),50)}}
                className="text-xs bg-[#1e293b] text-[#94a3b8] px-3 py-1.5 rounded-full hover:bg-[#334155] hover:text-white border border-[#334155]">
                {s}
              </button>
            ))}
          </div>
        )}
      </div>

      {results && (
        <>
          {/* Filters row */}
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex gap-1 bg-[#0a0f1e] border border-[#1e293b] rounded-xl p-1">
              {TABS.map(t=>(
                <button key={t} onClick={()=>{setTab(t);doSearch(query,t,1)}}
                  className={`px-4 py-1.5 rounded-lg text-xs font-semibold capitalize transition-all
                    ${tab===t?'bg-blue-600 text-white':'text-[#64748b] hover:text-white'}`}>
                  {t} {t!=='all'&&results.totals?.[t]>0&&<span className="ml-1 opacity-70">({results.totals[t]})</span>}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-2 ml-auto">
              <MdFilterList className="text-[#64748b]" size={16}/>
              <select value={filters.severity} onChange={e=>setFilters(f=>({...f,severity:e.target.value}))} className="sw-select w-auto text-xs">
                <option value="">Any Severity</option>
                {['critical','high','medium','low','info'].map(s=><option key={s} value={s}>{s}</option>)}
              </select>
              <select value={filters.status} onChange={e=>setFilters(f=>({...f,status:e.target.value}))} className="sw-select w-auto text-xs">
                <option value="">Any Status</option>
                {['open','investigating','resolved','closed'].map(s=><option key={s} value={s}>{s}</option>)}
              </select>
            </div>
          </div>

          {/* Result count */}
          <div className="text-sm text-[#64748b]">
            {loading ? 'Searching...' : (
              <><span className="text-white font-semibold">{total.toLocaleString()}</span> results for "<span className="text-blue-400">{results.query}</span>"</>
            )}
          </div>

          {/* Results */}
          {loading ? (
            <div className="space-y-3">
              {Array.from({length:5}).map((_,i)=><div key={i} className="h-20 bg-[#0f172a] rounded-xl border border-[#1e293b] animate-pulse"/>)}
            </div>
          ) : (
            <div className="space-y-3">
              {/* Logs */}
              {(tab==='all'||tab==='logs') && results.results.logs?.map(log=>(
                <div key={log._id} className="sw-card hover:border-blue-500/30 transition-colors">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1 flex-wrap">
                        <span className="text-xs bg-blue-500/10 text-blue-400 px-2 py-0.5 rounded font-semibold border border-blue-500/20">LOG</span>
                        <SeverityBadge severity={log.severity}/>
                        <span className="text-xs text-[#64748b]">{log.event_type?.replace(/_/g,' ')}</span>
                      </div>
                      <p className="text-sm text-[#94a3b8] font-mono truncate">{log.message||'—'}</p>
                      <div className="flex gap-4 mt-1.5 text-xs text-[#475569]">
                        {log.source_ip  && <span>IP: {log.source_ip}</span>}
                        {log.hostname   && <span>Host: {log.hostname}</span>}
                        {log.username   && <span>User: {log.username}</span>}
                        {log.event_id   && <span>EID: {log.event_id}</span>}
                      </div>
                    </div>
                    <div className="text-xs text-[#475569] font-mono shrink-0">
                      {log.timestamp ? format(new Date(log.timestamp),'MM/dd HH:mm') : '—'}
                    </div>
                  </div>
                </div>
              ))}

              {/* Alerts */}
              {(tab==='all'||tab==='alerts') && results.results.alerts?.map(alert=>(
                <div key={alert._id}
                  onClick={()=>navigate(`/alerts/${alert.alert_id||alert._id}`)}
                  className="sw-card hover:border-yellow-500/30 transition-colors cursor-pointer">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1 flex-wrap">
                        <span className="text-xs bg-yellow-500/10 text-yellow-400 px-2 py-0.5 rounded font-semibold border border-yellow-500/20">ALERT</span>
                        <SeverityBadge severity={alert.severity}/>
                        <StatusBadge status={alert.status}/>
                      </div>
                      <p className="text-sm font-semibold text-white truncate">{alert.title}</p>
                      <p className="text-xs text-[#64748b] mt-0.5 truncate">{alert.description}</p>
                    </div>
                    <div className="text-xs text-[#475569] font-mono shrink-0">
                      {alert.timestamp ? format(new Date(alert.timestamp),'MM/dd HH:mm') : '—'}
                    </div>
                  </div>
                </div>
              ))}

              {/* Incidents */}
              {(tab==='all'||tab==='incidents') && results.results.incidents?.map(inc=>(
                <div key={inc._id}
                  onClick={()=>navigate(`/incidents/${inc.incident_id||inc._id}`)}
                  className="sw-card hover:border-red-500/30 transition-colors cursor-pointer">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1 flex-wrap">
                        <span className="text-xs bg-red-500/10 text-red-400 px-2 py-0.5 rounded font-semibold border border-red-500/20">INCIDENT</span>
                        <SeverityBadge severity={inc.severity}/>
                        <StatusBadge status={inc.status}/>
                      </div>
                      <p className="text-sm font-semibold text-white truncate">{inc.title}</p>
                      <p className="text-xs text-[#64748b] mt-0.5">{inc.incident_id} · {inc.incident_type}</p>
                    </div>
                    <div className="text-xs text-[#475569] font-mono shrink-0">
                      {inc.created_at ? format(new Date(inc.created_at),'MM/dd HH:mm') : '—'}
                    </div>
                  </div>
                </div>
              ))}

              {total === 0 && (
                <div className="sw-card text-center py-16 text-[#475569]">
                  <MdSearch size={36} className="mx-auto mb-3 text-[#334155]"/>
                  No results found for "{results.query}"
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  )
}
