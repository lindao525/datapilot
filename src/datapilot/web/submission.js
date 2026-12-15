// Pending submissions live only in this page's memory. Neither credentials nor
// requests are written to browser storage, URLs, telemetry, or a service worker.
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(key=>[key,canonical(value[key])]));
  return value;
}

export class PendingSubmissions {
  #entries = new Map();
  #createKey;
  constructor(createKey = () => crypto.randomUUID()) { this.#createKey = createKey; }
  capture(endpoint, payload) {
    const serialized = JSON.stringify(canonical(payload));
    const existing = this.#entries.get(endpoint);
    if (existing?.serialized === serialized) return existing;
    const entry = Object.freeze({endpoint,serialized,body:Object.freeze(JSON.parse(serialized)),idempotencyKey:this.#createKey()});
    this.#entries.set(endpoint,entry);
    return entry;
  }
  peek(endpoint) { return this.#entries.get(endpoint); }
  complete(entry) {
    // Completion of an earlier request cannot clear a newer edited submission.
    if (this.#entries.get(entry.endpoint) === entry) this.#entries.delete(entry.endpoint);
  }
  invalidate(endpoint) { this.#entries.delete(endpoint); }
  clear() { this.#entries.clear(); }
}
