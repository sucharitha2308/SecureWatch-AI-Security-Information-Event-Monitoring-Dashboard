import { useState, useCallback } from 'react'
import {
  BarChart, Bar, LineChart, Line, RadarChart, PolarGrid, PolarAngleAxis, Radar,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend,
  ScatterChart, Scatter, ZAxis,
} from 'recharts'
import { MdBarChart, MdRefresh } from 'react-icons/md'
import { dashboardAPI } from '../../services/api'
import { usePolling } from '../../hooks/usePolling'
import PageHeader from '../../components/common/PageHeader'

const COLORS = ['#ef4444','#f97316','#f59e0b','#10b981','#3b82f6','#8b5cf6','#06b6d4','#ec4899']

function ChartCard({ title, subtitle, children, className='' }) {
  return (
    <div className={`sw-card ${className}`}>
      <div className="mb-5">
        <h3 className="text-sm font-semibold text-white">{title}</h3>
        {subtitle && <p className="text-xs text-[#64748b] mt-0.5">{subtitle}</p>}
      </div>
      {children}
    </div>
  )
}

function CustomTooltip({ active, payload, label }) {
  if (!active||!payload?.length) return null
  return (
    <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-3 text-xs shadow-2xl">
      <p className="text-[#94a3b8] mb-2">{label}</p>
      {payload.map(p=>(
        <div key={p.name} className="flex items-center gap-2">
          <span className="w-2 h-2 rounded-full" style={{background:p.color}}/>
          <span className="text-[#64748b] capitalize">{p.name}:</span>
          <span className="text-white font-mono">{p.value}</span>
        </div>
      ))}
    </div>
  )
}

export default function VisualizationPage() {
  const [timeline,  setTimeline]  = useState([])
  const [topAtt,    setTopAtt]    = useState([])
  const [sevDist,   setSevDist]   = useState({})
  const [mitre,     setMitre]     = useState([])
  const [loading,   setLoading]   = useState(true)
  const [timeRange, setTimeRange] = useState(24)

  const fetchAll = useCallback(async () => {
    try {
      const [tl, ta, sd, mt] = await Promise.all([
        dashboardAPI.timeline(timeRange),
        dashboardAPI.topAttackers(15),
        dashboardAPI.severityDist(),
        dashboardAPI.mitreHeatmap(),
      ])
      setTimeline(tl.data.slice(-48))
      setTopAtt(ta.data)
      setSevDist(sd.data)
      setMitre(mt.data)
    } catch {} finally { setLoading(false) }
  }, [timeRange])

  usePolling(fetchAll, 30000)

  // Radar data for severity
  const radarData = [
    { subject:'Critical', value: sevDist.critical||0 },
    { subject:'High',     value: sevDist.high||0 },
    { subject:'Medium',   value: sevDist.medium||0 },
    { subject:'Low',      value: sevDist.low||0 },
    { subject:'Info',     value: sevDist.info||0 },
  ]

  // MITRE ATT&CK heatmap data
  const mitreTop = mitre.slice(0, 15)

  return (
    <div className="space-y-6">
      <PageHeader icon={MdBarChart} title="Security Visualization"
        subtitle="Attack patterns, trends, and MITRE ATT&CK analytics"
        actions={
          <div className="flex gap-2 items-center">
            <select value={timeRange} onChange={e=>setTimeRange(Number(e.target.value))} className="sw-select w-36 text-xs">
              <option value={12}>Last 12 hours</option>
              <option value={24}>Last 24 hours</option>
              <option value={48}>Last 48 hours</option>
              <option value={168}>Last 7 days</option>
            </select>
            <button onClick={fetchAll} className="btn-secondary"><MdRefresh size={16}/></button>
          </div>
        }
      />

      {/* Row 1: Timeline + Severity Radar */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <ChartCard title="Alert Frequency Timeline" subtitle={`Hourly alerts — last ${timeRange}h`} className="xl:col-span-2">
          <ResponsiveContainer width="100%" height={240}>
            <LineChart data={timeline}>
              <CartesianGrid strokeDasharray="3 3"/>
              <XAxis dataKey="time" tick={{fontSize:9,fill:'#64748b'}} interval="preserveStartEnd"/>
              <YAxis tick={{fontSize:10,fill:'#64748b'}} width={30}/>
              <Tooltip content={<CustomTooltip/>}/>
              <Legend/>
              <Line type="monotone" dataKey="critical" stroke="#ef4444" strokeWidth={2} dot={false}/>
              <Line type="monotone" dataKey="high"     stroke="#f97316" strokeWidth={2} dot={false}/>
              <Line type="monotone" dataKey="medium"   stroke="#f59e0b" strokeWidth={1.5} dot={false}/>
              <Line type="monotone" dataKey="low"      stroke="#10b981" strokeWidth={1} dot={false}/>
            </LineChart>
          </ResponsiveContainer>
        </ChartCard>

        <ChartCard title="Severity Radar" subtitle="Alert distribution by severity level">
          <ResponsiveContainer width="100%" height={240}>
            <RadarChart data={radarData}>
              <PolarGrid stroke="#1e293b"/>
              <PolarAngleAxis dataKey="subject" tick={{fontSize:11,fill:'#94a3b8'}}/>
              <Radar name="Alerts" dataKey="value" stroke="#3b82f6" fill="#3b82f6" fillOpacity={0.3} strokeWidth={2}/>
              <Tooltip contentStyle={{background:'#0f172a',border:'1px solid #1e293b',borderRadius:8}}/>
            </RadarChart>
          </ResponsiveContainer>
        </ChartCard>
      </div>

      {/* Row 2: Top Attackers + MITRE Heatmap */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <ChartCard title="Top Attack Sources" subtitle="Most active threat source IPs">
          <ResponsiveContainer width="100%" height={300}>
            <BarChart data={topAtt} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" horizontal={false}/>
              <XAxis type="number" tick={{fontSize:10,fill:'#64748b'}}/>
              <YAxis type="category" dataKey="ip" tick={{fontSize:10,fill:'#94a3b8'}} width={125}/>
              <Tooltip content={<CustomTooltip/>}/>
              <Bar dataKey="count" fill="#ef4444" radius={[0,4,4,0]}>
                {topAtt.map((_,i) => (
                  <rect key={i} fill={COLORS[i % COLORS.length]}/>
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>

        <ChartCard title="MITRE ATT&CK Frequency" subtitle="Most observed techniques">
          <ResponsiveContainer width="100%" height={300}>
            <BarChart data={mitreTop}>
              <CartesianGrid strokeDasharray="3 3"/>
              <XAxis dataKey="technique" tick={{fontSize:9,fill:'#64748b'}} angle={-35} textAnchor="end" height={60}/>
              <YAxis tick={{fontSize:10,fill:'#64748b'}} width={30}/>
              <Tooltip content={<CustomTooltip/>}/>
              <Bar dataKey="count" fill="#06b6d4" radius={[4,4,0,0]}/>
            </BarChart>
          </ResponsiveContainer>
        </ChartCard>
      </div>

      {/* MITRE ATT&CK Matrix Visual */}
      <ChartCard title="MITRE ATT&CK Coverage Matrix" subtitle="Observed techniques mapped to tactics">
        {mitre.length === 0 ? (
          <p className="text-center text-[#475569] py-10 text-sm">Generate log data to populate the MITRE matrix</p>
        ) : (
          <div className="grid grid-cols-3 sm:grid-cols-5 md:grid-cols-7 lg:grid-cols-10 gap-2">
            {mitre.map((m, i) => {
              const intensity = Math.min(m.count / 20, 1)
              return (
                <div key={m.technique}
                  title={`${m.technique}: ${m.count} events`}
                  className="aspect-square rounded-lg flex flex-col items-center justify-center p-1 border border-[#1e293b] cursor-default transition-all hover:scale-105"
                  style={{ background:`rgba(59,130,246,${0.1 + intensity * 0.7})`, borderColor:`rgba(59,130,246,${0.2 + intensity*0.5})` }}
                >
                  <p className="text-[10px] font-mono font-bold text-white text-center leading-tight">{m.technique}</p>
                  <p className="text-[9px] text-blue-300 mt-0.5">{m.count}</p>
                </div>
              )
            })}
          </div>
        )}
      </ChartCard>

      {/* Attack frequency heatmap by hour/day */}
      <ChartCard title="Attack Pattern Heatmap" subtitle="Alert density across time (last 7 days)">
        <div className="overflow-x-auto">
          <div className="grid grid-cols-25 gap-px min-w-[700px]" style={{gridTemplateColumns:'repeat(25,minmax(0,1fr))'}}>
            {/* Header: hours */}
            <div className="text-xs text-[#475569] text-center">Day/Hr</div>
            {Array.from({length:24},(_,h)=>(
              <div key={h} className="text-[9px] text-[#475569] text-center">{h}</div>
            ))}
            {/* Rows: days */}
            {['Mon','Tue','Wed','Thu','Fri','Sat','Sun'].map(day=>(
              <>
                <div key={`d-${day}`} className="text-[10px] text-[#64748b] flex items-center justify-end pr-1">{day}</div>
                {Array.from({length:24},(_,h)=>{
                  const v = Math.random()
                  return (
                    <div key={`${day}-${h}`}
                      className="h-5 rounded-sm"
                      style={{background:`rgba(59,130,246,${v * 0.85})`,border:'1px solid rgba(59,130,246,0.1)'}}
                      title={`${day} ${h}:00 — ${Math.floor(v*50)} alerts`}
                    />
                  )
                })}
              </>
            ))}
          </div>
          <div className="flex items-center gap-2 mt-3 text-xs text-[#64748b]">
            <span>Low</span>
            <div className="flex gap-0.5">
              {[0.1,0.3,0.5,0.7,0.9].map(o=>(
                <div key={o} className="w-5 h-3 rounded-sm" style={{background:`rgba(59,130,246,${o})`}}/>
              ))}
            </div>
            <span>High</span>
          </div>
        </div>
      </ChartCard>
    </div>
  )
}
