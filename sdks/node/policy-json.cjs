'use strict';
/** Strict preflight for the shared declarative policy format, not application
 * payloads. Native JSON.parse validates syntax; the bounded token walk prevents
 * duplicate decoded names and number spellings that Go integer fields reject.
 * No reviver can detect duplicates after JSON.parse has already overwritten them.
 */
function parsePolicy(json) {
  const parsed = JSON.parse(json);
  let pos = 0, tokens = 0;
  const invalid = () => { throw Error('ambiguous or excessive policy JSON'); };
  const whitespace = () => { while (pos < json.length && ' \t\r\n'.includes(json[pos])) pos++; };
  const string = () => {
    const start = pos++;
    while (pos < json.length) {
      const c = json[pos++];
      if (c === '\\') pos++;
      else if (c === '"') return JSON.parse(json.slice(start, pos));
    }
    return invalid();
  };
  const walk = depth => {
    if (++tokens > 65536 || depth > 16) invalid();
    whitespace();
    if (json[pos] === '{') {
      pos++; whitespace();
      const seen = new Set();
      if (json[pos] !== '}') for (;;) {
        if (++tokens > 65536 || json[pos] !== '"') invalid();
        const name = string();
        if (seen.has(name)) invalid();
        seen.add(name); whitespace();
        if (json[pos++] !== ':') invalid();
        walk(depth + 1); whitespace();
        if (json[pos] !== ',') break;
        pos++; whitespace();
      }
      if (json[pos++] !== '}') invalid();
    } else if (json[pos] === '[') {
      pos++; whitespace();
      if (json[pos] !== ']') for (;;) {
        walk(depth + 1); whitespace();
        if (json[pos] !== ',') break;
        pos++;
      }
      if (json[pos++] !== ']') invalid();
    } else if (json[pos] === '"') {
      string();
    } else {
      const start = pos;
      while (pos < json.length && !' \t\r\n,]}'.includes(json[pos])) pos++;
      const token = json.slice(start, pos);
      if (!['true', 'false', 'null'].includes(token) && !/^-?(0|[1-9][0-9]*)$/.test(token)) invalid();
    }
  };
  walk(0); whitespace();
  if (pos !== json.length) invalid();
  return parsed;
}

module.exports = {parsePolicy};
