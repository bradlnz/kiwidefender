const assert = require('node:assert/strict')
const fs = require('node:fs')
const vm = require('node:vm')
const {webcrypto} = require('node:crypto')
const calls = [], listeners = {}, docListeners = {}
let interval
class XHR {
  constructor() { this.headers = {}; this.listeners = {}; this.status = 200 }
  open(method, url) { this.method = method; this.url = url }
  setRequestHeader(name, value) { this.headers[name] = value }
  addEventListener(name, fn) { this.listeners[name] = fn }
  send() { this.listeners.loadend?.() }
}
const document = {querySelector: selector => selector.includes('csrf-token') ? {content:'csrf'} : {content:`00-${'a'.repeat(32)}-${'b'.repeat(16)}-01`}, addEventListener: (name, fn) => docListeners[name] = fn}
const window = {crypto:webcrypto, addEventListener:(name, fn) => listeners[name] = fn, fetch: async (input, init) => {
  calls.push({input, init})
  if (String(input).includes('fail')) throw new TypeError('token=secret failed')
  return {status:200}
}}
const context = {window, document, crypto:webcrypto, location:new URL('https://app.test/page'), URL, Headers, Request, TextEncoder, XMLHttpRequest:XHR, Uint8Array, WeakMap, Date, setInterval: fn => interval = fn}
const source = fs.readFileSync('sdks/ruby/app/assets/javascripts/kiwidefender/telemetry.js', 'utf8')
vm.runInNewContext(source, context)
const installed = window.fetch
vm.runInNewContext(source, context)
assert.equal(window.fetch, installed)
;(async () => {
  const request = new Request('https://app.test/api?token=secret', {method:'POST', headers:{Authorization:'Bearer private'}, body:'private'})
  assert.equal((await window.fetch(request)).status, 200)
  assert.equal(calls[0].init.headers.get('Authorization'), 'Bearer private')
  const parent = calls[0].init.headers.get('traceparent')
  assert.match(parent, /^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/)
  await window.fetch('https://other.test/api')
  assert.equal(calls[1].init, undefined)
  await window.fetch('/api', {headers:{traceparent:'existing'}})
  assert.equal(calls[2].init.headers.traceparent, 'existing')
  await assert.rejects(window.fetch('/fail'), /secret/)
  const xhr = new XHR()
  xhr.open('GET', '/data'); xhr.send()
  assert.match(xhr.headers.traceparent, /^00-/)
  listeners.error({message:'token=secret', error:new Error('token=secret')})
  interval()
  const exported = calls.filter(c => String(c.input).endsWith('/telemetry/browser_spans'))
  assert.equal(exported.length, 1)
  const spans = JSON.parse(exported[0].init.body).spans
  assert.equal(spans.length, 4)
  assert.equal(spans[0].trace_id, parent.slice(3,35))
  assert.equal(spans[0].span_id, parent.slice(36,52))
  assert.equal(spans[1].error.type, 'TypeError')
  assert.equal(spans[3].parent_span_id, 'b'.repeat(16))
  assert.equal(spans[3].trace_id, 'a'.repeat(32))
  assert(!exported[0].init.body.includes('secret'))
  assert(!exported[0].init.body.includes('private'))
  interval()
  assert.equal(calls.filter(c => String(c.input).endsWith('/telemetry/browser_spans')).length, 1)
  console.log('Browser fetch, XHR, propagation, exceptions, privacy and recursion checks passed')
})().catch(error => {console.error(error); process.exitCode = 1})
