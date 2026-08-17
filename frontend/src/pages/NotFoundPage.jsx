import { useNavigate } from 'react-router-dom'
import { MdShield } from 'react-icons/md'

export default function NotFoundPage() {
  const navigate = useNavigate()
  return (
    <div className="min-h-screen bg-[#0a0f1e] flex items-center justify-center">
      <div className="text-center">
        <div className="w-16 h-16 bg-[#1e293b] rounded-2xl flex items-center justify-center mx-auto mb-5">
          <MdShield className="text-[#475569] text-3xl"/>
        </div>
        <h1 className="text-6xl font-bold text-[#1e293b] mb-2">404</h1>
        <p className="text-xl font-semibold text-white mb-2">Page Not Found</p>
        <p className="text-[#64748b] mb-6">The page you're looking for doesn't exist in this SOC platform.</p>
        <button onClick={() => navigate('/dashboard')} className="btn-primary mx-auto">
          Return to Dashboard
        </button>
      </div>
    </div>
  )
}
