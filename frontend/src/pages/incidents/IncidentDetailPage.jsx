import { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { MdArrowBack, MdTimeline, MdBook, MdAdd, MdSend } from 'react-icons/md'
import { format } from 'date-fns'
import { incidentsAPI } from '../../services/api'
import { useAuth } from '../../context/AuthContext'
import SeverityBadge from '../../components/common/SeverityBadge'
import StatusBadge from '../../components/common/StatusBadge'
import toast from 'react-hot-toast'

const STATUS_FLOW = ['open','in_progress','contained','eradicated','recovered','closed']

export default function IncidentDetailPage() {
  const { id }      = useParams()
  const navigate    = useNavigate()
  const { user }    = useAuth()
  const [incident,  setIncident]  = useState(null)
  const [playbook,  setPlaybook]  = useState(null)
  const [loading,   setLoading]   = useState(true)
  const [timeEvent, setTimeEvent] = useState({ event_type:'investigation', description:'' })
  const [tab,       setTab]       = useState('overview')

  useEffect(() => {
    Promise.all([incidentsAPI.get(id), incidentsAPI.playbook(id)])
      .then(([ir, pr]) => { setIncident(ir.data); setPlaybook(pr.data) })
      .catch(() => toast.error('Incident not found'))
      .finally(() => setLoading(false))
  }, [id])

  const handleStatusChange = async (status) => {
    try {
      await incidentsAPI.update(id, { status })
      setIncident(i => ({ ...i, status }))
      toast.success(`Status → ${status}`)
    } catch { toast.error('Update failed') }
  }

  const handleAddTimeline = async () => {
    if (!timeEvent.description.trim()) return
    try {
      await incidentsAPI.addTimeline(id, { ...timeEvent, actor: user.full_name })
      setIncident(inc => ({
        ...inc,
        timeline: [...(inc.timeline||[]), {
          ...timeEvent, actor: user.full_name,
          timestamp: new Date().toISOString(),
        }],
      }))
      setTimeEvent(t => ({ ...t, description:'' }))
      toast.success('Timeline event added')
    } catch { toast.error('Failed') }
  }

  if (loading) return <div className="flex items-center justify-center h-64"><div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin"/></div>
  if (!incident) return <div className="sw-card text-center py-20 text-[#64748b]">Incident not found</div>

  const currentStepIdx = STATUS_FLOW.indexOf(incident.status)

  return (
    <div className="space-y-6 max-w-6xl">
      {/* Header */}
      <div className="flex items-start gap-4">
        <button onClick={() => navigate('/incidents')}
          className="mt-1 p-2 rounded-lg hover:bg-[#1e293b] text-[#64748b] hover:text-white transition-colors">
          <MdArrowBack size={20}/>
        </button>
        <div className="flex-1">
          <div className="flex items-center gap-3 flex-wrap mb-2">
            <SeverityBadge severity={incident.severity}/>
            <StatusBadge status={incident.status}/>
            <span className="text-xs font-mono text-[#475569]">{incident.incident_id}</span>
          </div>
          <h1 className="text-xl font-bold text-white">{incident.title}</h1>
          <p className="text-sm text-[#64748b] mt-1">{incident.description}</p>
        </div>
      </div>

      {/* Status stepper */}
      <div className="sw-card">
        <div className="flex items-center justify-between overflow-x-auto gap-2 pb-1">
          {STATUS_FLOW.map((s, i) => (
            <button key={s}
              onClick={() => handleStatusChange(s)}
              className={`flex-1 min-w-[80px] py-2 px-3 rounded-lg text-xs font-semibold transition-all
                ${i <= currentStepIdx ? 'bg-blue-600 text-white' : 'bg-[#1e293b] text-[#64748b] hover:bg-[#334155]'}`}
            >
              {s.replace('_',' ').toUpperCase()}
            </button>
          ))}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-1 bg-[#0a0f1e] border border-[#1e293b] rounded-xl p-1 w-fit">
        {['overview','timeline','playbook','mitre'].map(t => (
          <button key={t} onClick={() => setTab(t)}
            className={`px-4 py-2 rounded-lg text-xs font-semibold transition-all capitalize
              ${tab===t?'bg-blue-600 text-white':'text-[#64748b] hover:text-white'}`}
          >{t}</button>
        ))}
      </div>

      {/* Tab content */}
      {tab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 space-y-5">
            <div className="sw-card">
              <h3 className="text-sm font-semibold text-white mb-4">Incident Details</h3>
              <div className="grid grid-cols-2 gap-3">
                {[
                  ['Type',            incident.incident_type?.replace(/_/g,' ')],
                  ['Created',         incident.created_at ? format(new Date(incident.created_at),'MMM d, yyyy HH:mm') : '—'],
                  ['Lead Analyst',    incident.lead_analyst_name||'Unassigned'],
                  ['Alert Count',     incident.alert_ids?.length||0],
                  ['Affected Systems',incident.affected_systems?.join(', ')||'—'],
                  ['Affected Users',  incident.affected_users?.join(', ')||'—'],
                  ['Data Compromised',incident.data_compromised?'⚠ YES':'No'],
                  ['Attack Vector',   incident.attack_vector||'—'],
                ].map(([k,v])=>(
                  <div key={k} className="bg-[#0a0f1e] rounded-lg p-3 border border-[#1e293b]">
                    <p className="text-xs text-[#64748b] mb-1">{k}</p>
                    <p className="text-sm text-white">{String(v)}</p>
                  </div>
                ))}
              </div>
            </div>

            {incident.remediation_steps?.length>0 && (
              <div className="sw-card">
                <h3 className="text-sm font-semibold text-white mb-4">Remediation Steps</h3>
                <ol className="space-y-2">
                  {incident.remediation_steps.map((step,i) => (
                    <li key={i} className="flex items-start gap-3 text-sm text-[#94a3b8]">
                      <span className="w-6 h-6 rounded-full bg-blue-600/20 border border-blue-500/30 text-blue-400 text-xs flex items-center justify-center shrink-0 mt-0.5 font-bold">{i+1}</span>
                      {step}
                    </li>
                  ))}
                </ol>
              </div>
            )}
          </div>

          <div className="space-y-5">
            <div className="sw-card">
              <h3 className="text-sm font-semibold text-white mb-3">Quick Update</h3>
              <div className="space-y-2">
                {['contained','eradicated','recovered','closed'].map(s=>(
                  <button key={s} onClick={()=>handleStatusChange(s)}
                    className="w-full btn-secondary text-xs justify-start">
                    Mark as {s.replace('_',' ')}
                  </button>
                ))}
              </div>
            </div>

            {playbook && (
              <div className="sw-card border border-emerald-500/20 bg-emerald-500/5">
                <h3 className="text-sm font-semibold text-emerald-400 mb-2 flex items-center gap-2"><MdBook size={16}/>Playbook Active</h3>
                <p className="text-xs text-[#64748b]">{playbook.name}</p>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'timeline' && (
        <div className="space-y-5">
          <div className="sw-card">
            <h3 className="text-sm font-semibold text-white mb-4 flex items-center gap-2"><MdTimeline size={18} className="text-blue-400"/>Attacker Timeline</h3>
            <div className="relative">
              <div className="absolute left-4 top-0 bottom-0 w-px bg-[#1e293b]"/>
              <div className="space-y-4 ml-10">
                {(incident.timeline||[]).slice().reverse().map((ev, i) => (
                  <div key={i} className="relative">
                    <div className="absolute -left-[30px] w-4 h-4 rounded-full bg-blue-600 border-2 border-[#0a0f1e] top-0.5"/>
                    <div className="bg-[#0a0f1e] border border-[#1e293b] rounded-xl p-4">
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-xs font-semibold text-blue-400 capitalize">{ev.event_type?.replace(/_/g,' ')}</span>
                        <span className="text-xs text-[#475569] font-mono">{ev.timestamp?format(new Date(ev.timestamp),'MMM d HH:mm:ss'):'—'}</span>
                      </div>
                      <p className="text-sm text-[#94a3b8]">{ev.description}</p>
                      {ev.actor && <p className="text-xs text-[#475569] mt-1">By: {ev.actor}</p>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="sw-card">
            <h3 className="text-sm font-semibold text-white mb-4">Add Timeline Event</h3>
            <div className="flex gap-3">
              <select value={timeEvent.event_type} onChange={e=>setTimeEvent(t=>({...t,event_type:e.target.value}))} className="sw-select w-48 text-xs">
                {['investigation','containment','eradication','communication','discovery','analysis','remediation'].map(s=><option key={s}>{s}</option>)}
              </select>
              <input value={timeEvent.description}
                onChange={e=>setTimeEvent(t=>({...t,description:e.target.value}))}
                placeholder="Describe the event..." className="sw-input flex-1 text-sm"/>
              <button onClick={handleAddTimeline} disabled={!timeEvent.description.trim()} className="btn-primary px-4">
                <MdSend size={16}/>
              </button>
            </div>
          </div>
        </div>
      )}

      {tab === 'playbook' && playbook && (
        <div className="sw-card">
          <h3 className="text-lg font-bold text-white mb-2">{playbook.name}</h3>
          <p className="text-sm text-[#64748b] mb-6">Follow these steps to respond to this incident systematically.</p>
          <ol className="space-y-4">
            {playbook.steps.map((step, i) => (
              <li key={i} className="flex items-start gap-4">
                <div className="w-8 h-8 rounded-full bg-blue-600 text-white text-sm font-bold flex items-center justify-center shrink-0">{i+1}</div>
                <div className="flex-1 bg-[#0a0f1e] border border-[#1e293b] rounded-xl p-4">
                  <p className="text-sm text-[#e2e8f0]">{step}</p>
                </div>
              </li>
            ))}
          </ol>
          {playbook.mitre_techniques?.length>0 && (
            <div className="mt-6">
              <p className="text-xs text-[#64748b] mb-2">Related MITRE ATT&CK Techniques</p>
              <div className="flex flex-wrap gap-2">
                {playbook.mitre_techniques.map(t=>(
                  <a key={t} href={`https://attack.mitre.org/techniques/${t}/`} target="_blank" rel="noreferrer"
                    className="text-xs bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 px-3 py-1.5 rounded-full hover:bg-cyan-500/20">
                    {t}
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'mitre' && (
        <div className="sw-card">
          <h3 className="text-sm font-semibold text-white mb-4">MITRE ATT&CK Coverage</h3>
          {incident.mitre_techniques?.length > 0 ? (
            <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
              {incident.mitre_techniques.map(mt => (
                <a key={mt.technique_id}
                  href={`https://attack.mitre.org/techniques/${mt.technique_id?.replace('.','/') || ''}`}
                  target="_blank" rel="noreferrer"
                  className="bg-[#0a0f1e] border border-cyan-500/20 rounded-xl p-4 hover:border-cyan-500/50 transition-colors">
                  <p className="text-sm font-bold text-cyan-400 font-mono mb-1">{mt.technique_id}</p>
                  <p className="text-xs font-semibold text-white">{mt.technique_name}</p>
                  <p className="text-xs text-[#64748b] mt-1">{mt.tactic}</p>
                </a>
              ))}
            </div>
          ) : (
            <p className="text-sm text-[#475569] text-center py-8">No MITRE techniques mapped to this incident yet.</p>
          )}
        </div>
      )}
    </div>
  )
}
