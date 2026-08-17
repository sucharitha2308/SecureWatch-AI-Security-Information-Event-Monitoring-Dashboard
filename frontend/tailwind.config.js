/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        // SecureWatch brand palette
        sw: {
          bg:       '#0a0f1e',   // main background
          surface:  '#0f172a',   // card/panel background
          border:   '#1e293b',   // border
          hover:    '#1e293b',   // hover state
          accent:   '#3b82f6',   // primary blue
          success:  '#10b981',   // green
          warning:  '#f59e0b',   // amber
          danger:   '#ef4444',   // red
          critical: '#dc2626',   // deep red
          info:     '#06b6d4',   // cyan
          text:     '#e2e8f0',   // main text
          muted:    '#64748b',   // secondary text
          purple:   '#8b5cf6',   // purple accent
        }
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      animation: {
        'pulse-slow':   'pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite',
        'blink':        'blink 1s step-end infinite',
        'slide-in':     'slideIn 0.3s ease-out',
        'fade-in':      'fadeIn 0.4s ease-out',
        'glow':         'glow 2s ease-in-out infinite alternate',
        'scan':         'scan 3s linear infinite',
      },
      keyframes: {
        blink:   { '0%,100%': { opacity: 1 }, '50%': { opacity: 0 } },
        slideIn: { from: { transform: 'translateX(-20px)', opacity: 0 }, to: { transform: 'translateX(0)', opacity: 1 } },
        fadeIn:  { from: { opacity: 0, transform: 'translateY(8px)' }, to: { opacity: 1, transform: 'translateY(0)' } },
        glow:    { from: { boxShadow: '0 0 5px #3b82f6' }, to: { boxShadow: '0 0 20px #3b82f6, 0 0 40px #3b82f660' } },
        scan:    { '0%': { top: 0 }, '100%': { top: '100%' } },
      },
      backgroundImage: {
        'grid-pattern': "url(\"data:image/svg+xml,%3csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32' width='32' height='32' fill='none' stroke='rgb(30 41 59 / 0.5)'%3e%3cpath d='M0 .5H31.5V32'/%3e%3c/svg%3e\")",
      },
    },
  },
  plugins: [],
}
