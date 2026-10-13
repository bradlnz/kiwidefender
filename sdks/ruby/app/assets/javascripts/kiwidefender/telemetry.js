(() => {
  if (window.kiwidefenderTelemetry || !window.crypto?.getRandomValues) return
  window.kiwidefenderTelemetry = true
  const send = window.fetch.bind(window)
  const endpoint = new URL('/telemetry/browser_spans', location.href)
  const queue = []
  let sent = 0, reset = Date.now()
  const scrub = value => String(value || '').replace(/(https?:\/\/[^\s?#]+)[?#][^\s)]*/g, '$1')
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, '[email]')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [filtered]')
    .replace(/\b(password|token|secret|api_key)\s*[:=]\s*[^\s,;]+/gi, '$1=[filtered]')
  const diagnostic = error => ({type: scrub(error?.name || 'Error').slice(0, 100), message: scrub(error?.message || error || 'Unknown error').slice(0, 1000), stack: scrub(error?.stack).slice(0, 1000)})
  const id = bytes => Array.from(crypto.getRandomValues(new Uint8Array(bytes)), n => n.toString(16).padStart(2, '0')).join('')
  function begin(method) {
    if (Date.now() - reset >= 60000) { sent = 0; reset = Date.now() }
    if (sent >= 100) return null
    sent++
    const span = {trace_id: id(16), span_id: id(8), method, started_at: Date.now()}
    const page = document.querySelector('meta[name="traceparent"]')?.content
    if (!method && /^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/.test(page)) {
      span.trace_id = page.slice(3, 35); span.parent_span_id = page.slice(36, 52)
    }
    return span
  }
  function finish(span, status, error) {
    if (!span || span.ended_at || queue.length >= 20) return
    span.ended_at = Math.max(span.started_at, Date.now())
    span.status = status
    if (error) span.error = diagnostic(error)
    if (new TextEncoder().encode(JSON.stringify({spans: [...queue, span]})).byteLength > 60000) flush()
    queue.push(span)
    if (queue.length === 20) flush()
  }
  function flush() {
    const csrf = document.querySelector('meta[name="csrf-token"]')?.content
    if (!queue.length || !csrf) return
    const spans = queue.splice(0, 20)
    // Use the original fetch: exporting telemetry must never trace itself.
    send(endpoint.href, {method: 'POST', credentials: 'same-origin', keepalive: true,
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf}, body: JSON.stringify({spans})}).catch(() => {})
  }
  const eligible = url => url.origin === location.origin && !url.pathname.startsWith('/telemetry/')
  const parent = span => `00-${span.trace_id}-${span.span_id}-01`
  window.fetch = function(input, init) {
    let span, options = init
    try {
      const request = input instanceof Request ? input : null
      const url = new URL(request ? request.url : input, location.href)
      const headers = new Headers(init?.headers ?? request?.headers)
      const method = (init?.method || request?.method || 'GET').toUpperCase()
      if (eligible(url) && !headers.has('traceparent') && ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].includes(method)) {
        span = begin(method)
        if (span) { headers.set('traceparent', parent(span)); options = {...init, headers} }
      }
    } catch (_) { /* Instrumentation must preserve native fetch validation. */ }
    let result
    try { result = send(input, options) } catch (error) { finish(span, 0, error); throw error }
    return result.then(response => { finish(span, response.status); return response }, error => { finish(span, 0, error); throw error })
  }
  const open = XMLHttpRequest.prototype.open, setHeader = XMLHttpRequest.prototype.setRequestHeader, xhrSend = XMLHttpRequest.prototype.send
  const requests = new WeakMap()
  XMLHttpRequest.prototype.open = function(method, url, ...rest) {
    const result = open.call(this, method, url, ...rest)
    requests.delete(this)
    try { if (eligible(new URL(url, location.href))) requests.set(this, {method: String(method).toUpperCase()}) } catch (_) {}
    return result
  }
  XMLHttpRequest.prototype.setRequestHeader = function(name, value) {
    const result = setHeader.call(this, name, value)
    if (String(name).toLowerCase() === 'traceparent' && requests.has(this)) requests.get(this).parent = true
    return result
  }
  XMLHttpRequest.prototype.send = function(body) {
    const request = requests.get(this)
    const span = request && !request.parent && ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].includes(request.method) ? begin(request.method) : null
    if (span) {
      setHeader.call(this, 'traceparent', parent(span))
      this.addEventListener('loadend', () => finish(span, this.status, this.status === 0 ? new Error('Network request failed or aborted') : null), {once: true})
    }
    try { return xhrSend.call(this, body) } catch (error) { finish(span, 0, error); throw error }
  }
  window.addEventListener('error', event => { if (event.message) finish(begin(), 0, event.error || event.message) })
  window.addEventListener('unhandledrejection', event => finish(begin(), 0, event.reason || 'Unhandled promise rejection'))
  window.addEventListener('pagehide', flush)
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') flush() })
  setInterval(flush, 5000)
})()
