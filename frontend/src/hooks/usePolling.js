import { useEffect, useRef } from 'react'

/**
 * Custom hook that calls `fn` immediately and then every `interval` ms.
 * Stops polling when the component unmounts.
 */
export function usePolling(fn, interval = 30000, enabled = true) {
  const fnRef = useRef(fn)
  fnRef.current = fn

  useEffect(() => {
    if (!enabled) return
    fnRef.current()
    const id = setInterval(() => fnRef.current(), interval)
    return () => clearInterval(id)
  }, [interval, enabled])
}
