import { useState, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import { MdBugReport, MdRefresh, MdAdd, MdFilterList } from 'react-icons/md'
import { format } from 'date-fns'
import { incidentsAPI } from '../../services/api'
import { usePolling } from '../../hooks/usePolling'
import SeverityBadge from '../../components/common/SeverityBadge'
import StatusBadge from '../../components/common/StatusBadge'
import PageHeader from '../../components/common/PageHeader'
import toast from 'react-hot-toast'

const STATUSES   = ['','open','in_progress','contained','eradicated','recovered','closed']
const SEVERITIES = ['','critical','high','medium','low']

function CreateModal({ onClose, onCreate }) {
  const [form, setForm] = useState({
    title:'', description:'', severity:'high', incident_type:'malware', affected_systems:'', affected_users:''
  })
  const [loading, setLoading] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    if (!form.title || !form.description) { toast.error('Title and description required'); return }
    setLoading(true)
    try {
      const payload = {
        ...form,
        affected_systems: form.affected_systems ? form.affected_systems.split(',').map(s=>s.trim()) : [],
        affected_users:   form.affected_users   ? form.affected_users.split(',').map(s=>s.trim()) : [],
      }
      await onCreate(payload)
      onClose()
    } finally { setLoading(false) }
  }

  return (
    <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4" onClick={onClose}>
      <div className="bg-[#0f172a] border border-[#1e293b] rounded-2xl p-6 max-w-lg w-full animate-fade-in" onClick={e=>e.stopPropagation()}>
        <h2 className="text-lg font-bold text-white mb-5">Create Incident</h2>
        <form onSubmit={handleSubmit} className="space-y-4">
          <div><label className="sw-label">Title *</label><input value={form.title} onChange={e=>setForm(f=>({...f,title:e.target.value}))} className="sw-input" placeholder="Incident title" /></div>
          <div><label className="sw-label">Description *</label><textarea value={form.description} onChange={e=>setForm(f=>({...f,description:e.target.value}))} className="sw-input h-24 resize-none" placeholder="Incident description" /></div>
          <div className="grid grid-cols-2 gap-4">
            <div><label className="sw-label">Severity</label>
              <select value={form.severity} onChange={e=>setForm(f=>({...f,severity:e.target.value}))} className="sw-select">
                {['critical','high','medium','low'].map(s=><option key={s} value={s}>{s}</option>)}
              </select>
            </div>
            <div><label className="sw-label">Type</label>
              <select value={form.incident_type} onChange={e=>setForm(f=>({...f,incident_type:e.target.value}))} className="sw-select">
                {['malware','brute_force','phishing','data_exfiltration','ransomware','insider_threat','other'].map(s=><option key={s} value={s}>{s.replace(/_/g,' ')}</option>)}
              </select>
            </div>
          </div>
          <div><label className="sw-label">Affected Systems (comma-separated)</label><input value={form.affected_systems} onChange={e=>setForm(f=>({...f,affected_systems:e.target.value}))} className="sw-input" placeholder="DC01, WEB-SRV01" /></div>
          <div><label className="sw-label">Affected Users (comma-separated)</label><input value={form.affected_users} onChange={e=>setForm(f=>({...f,affected_users:e.target.value}))} className="sw-input" placeholder="john.doe, jane.smith" /></div>
          <div className="flex gap-3 pt-2">
            <button type="button" onClick={onClose} className="btn-secondary flex-1">Cancel</button>
            <button type="submit" disabled={loading} className="btn-primary flex-1">{loading?'Creating...':'Create Incident'}</button>
          </div>
        </form>
      </div>
    </div>
  )
}

const STATUS_COLORS = {
  open:'border-l-red-500', in_progress:'border-l-yellow-500',
  contained:'border-l-blue-500', eradicated:'border-l-purple-500',
  recovered:'border-l-emerald-500', closed:'border-l-slate-500',
}

export default function IncidentsPage() {
  const navigate = useNavigate()
  const [incidents, setIncidents] = useState([])
  const [total,     setTotal]     = useState(0)
  const [page,      setPage]      = useState(1)
  const [loading,   setLoading]   = useState(true)
  const [showCreate,setShowCreate]= useState(false)
  const [filters,   setFilters]   = useState({ status:'', severity:'' })

  const fetchIncidents = useCallback(async () => {
    try {
      const params = { page, page_size:20, ...Object.fromEntries(Object.entries(filters).filter(([,v])=>v)) }
      const { data } = await incidentsAPI.list(params)
      setIncidents(data.items)
      setTotal(data.total)
    } catch {} finally { setLoading(false) }
  }, [page, filters])

  usePolling(fetchIncidents, 20000)

  const handleCreate = async (payload) => {
    try {
      const { data } = await incidentsAPI.create(payload)
      toast.success(`Incident created: ${data.incident_id}`)
      fetchIncidents()
    } catch { toast.error('Failed to create incident') }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        icon={MdBugReport}
        title="Incident Response"
        subtitle={`${total} total incidents`}
        actions={
          <div className="flex gap-2">
            <button onClick={fetchIncidents} className="btn-secondary"><MdRefresh size={16}/></button>
            <button onClick={()=>setShowCreate(true)} className="btn-primary"><MdAdd size={16}/> New Incident</button>
          </div>
        }
      />

      {/* Filters */}
      <div className="sw-card flex flex-wrap gap-3 items-center">
        <MdFilterList className="text-[#64748b]" size={18}/>
        {[
          { key:'status',   opts:STATUSES,   label:'All Statuses' },
          { key:'severity', opts:SEVERITIES, label:'All Severities' },
        ].map(({ key, opts, label }) => (
          <select key={key} value={filters[key]} onChange={e=>{setFilters(f=>({...f,[key]:e.target.value}));setPage(1)}} className="sw-select w-auto text-xs">
            <option value="">{label}</option>
            {opts.filter(Boolean).map(o=><option key={o} value={o}>{o.replace(/_/g,' ')}</option>)}
          </select>
        ))}
      </div>

      {/* Incident list */}
      <div className="space-y-3">
        {loading ? Array.from({length:5}).map((_,i)=>(
          <div key={i} className="h-28 bg-[#0f172a] rounded-xl border border-[#1e293b] animate-pulse"/>
        )) : incidents.length===0 ? (
          <div className="sw-card text-center py-20 text-[#475569]">
            <MdBugReport size={40} className="mx-auto mb-3 text-[#334155]"/>
            No incidents found. <button className="text-blue-400 hover:underline" onClick={()=>setShowCreate(true)}>Create one</button>
          </div>
        ) : incidents.map(inc => (
          <div key={inc._id}
            onClick={() => navigate(`/incidents/${inc.incident_id||inc._id}`)}
            className={`sw-card border-l-4 ${STATUS_COLORS[inc.status]||'border-l-slate-500'} hover:bg-[#1e293b]/30 transition-all cursor-pointer`}
          >
            <div className="flex items-start justify-between gap-4">
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap mb-2">
                  <SeverityBadge severity={inc.severity} />
                  <StatusBadge   status={inc.status} />
                  <span className="text-xs font-mono text-[#475569]">{inc.incident_id}</span>
                  <span className="text-xs bg-[#1e293b] text-[#64748b] px-2 py-0.5 rounded capitalize">{inc.incident_type?.replace(/_/g,' ')}</span>
                </div>
                <h3 className="text-sm font-semibold text-white truncate">{inc.title}</h3>
                <p className="text-xs text-[#64748b] mt-1 truncate">{inc.description}</p>
                <div className="flex items-center gap-4 mt-2 text-xs text-[#475569] flex-wrap">
                  {inc.affected_systems?.length>0 && <span>💻 {inc.affected_systems.slice(0,3).join(', ')}{inc.affected_systems.length>3?'…':''}</span>}
                  {inc.affected_users?.length>0   && <span>👥 {inc.affected_users.length} user(s)</span>}
                  {inc.lead_analyst_name && <span>🔍 {inc.lead_analyst_name}</span>}
                  {inc.created_at && <span className="ml-auto">{format(new Date(inc.created_at),'MMM d, yyyy HH:mm')}</span>}
                </div>
              </div>
              <div className="shrink-0 text-right">
                <div className="text-xs text-[#64748b]">{inc.alert_ids?.length||0} alerts</div>
                <div className="text-xs text-[#64748b] mt-1">{inc.timeline?.length||0} events</div>
              </div>
            </div>
          </div>
        ))}
      </div>

      {showCreate && <CreateModal onClose={()=>setShowCreate(false)} onCreate={handleCreate} />}
    </div>
  )
}
