// Fetch-based SSE keeps the access credential in an Authorization header.
export class EventStreamError extends Error {
  constructor(code, status = 0) { super(code); this.code = code; this.status = status; }
}

function safeErrorCode(payload, fallback = 'task_stream_unavailable') {
  const code = payload?.error?.code;
  return typeof code === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(code) ? code : fallback;
}

export class SSEParser {
  constructor(emit) { this.emit = emit; this.buffer = ''; this.event = ''; this.data = []; this.id = undefined; }
  feed(chunk, final = false) {
    this.buffer += chunk;
    if (this.buffer.length > 1048576) throw new EventStreamError('stream_invalid');
    let newline;
    while ((newline = this.buffer.indexOf('\n')) >= 0) {
      let line = this.buffer.slice(0, newline);
      this.buffer = this.buffer.slice(newline + 1);
      if (line.endsWith('\r')) line = line.slice(0, -1);
      this.line(line);
    }
    // An incomplete frame is discarded on disconnect, then replayed by its event ID.
    if (final) this.buffer = '';
  }
  line(line) {
    if (!line) {
      if (this.data.length) this.emit({event: this.event || 'message', data: this.data.join('\n'), id: this.id});
      this.event = ''; this.data = []; this.id = undefined; return;
    }
    if (line.startsWith(':')) return;
    const colon = line.indexOf(':');
    const field = colon < 0 ? line : line.slice(0, colon);
    let value = colon < 0 ? '' : line.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    if (field === 'event') this.event = value;
    if (field === 'data') { this.data.push(value); if (this.data.join('\n').length > 1048576) throw new EventStreamError('stream_invalid'); }
    if (field === 'id' && !value.includes('\0')) this.id = value;
  }
}

function delay(milliseconds, signal) {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(new DOMException('Aborted', 'AbortError')); return; }
    const abort = () => { clearTimeout(timer); reject(new DOMException('Aborted', 'AbortError')); };
    const timer = setTimeout(() => { signal.removeEventListener('abort', abort); resolve(); }, milliseconds);
    signal.addEventListener('abort', abort, {once: true});
  });
}

export async function followEvents({url, token, signal, onProgress, onSnapshot, onDone, onState, lastEventId = 0, fetchImpl = fetch}) {
  let last = lastEventId, failures = 0;
  const backoff = [1000, 2000, 4000, 8000, 15000];
  while (!signal.aborted) {
    let reader;
    try {
      onState('connecting');
      const headers = {Authorization: `Bearer ${token}`, Accept: 'text/event-stream'};
      if (last > 0) headers['Last-Event-ID'] = String(last);
      const response = await fetchImpl(url, {headers, signal, cache: 'no-store', credentials: 'same-origin'});
      if (!response.ok) {
        let code = 'stream_http_error';
        try { code = safeErrorCode(await response.json(), code); } catch { /* Status remains authoritative. */ }
        throw new EventStreamError(code, response.status);
      }
      if (!response.headers.get('content-type')?.includes('text/event-stream') || !response.body) throw new EventStreamError('stream_invalid');
      onState('connected');
      let done = false;
      const parser = new SSEParser(frame => {
        // A revocation frame terminates access immediately, including malformed payloads.
        if (frame.event === 'access_revoked') throw new EventStreamError('access_revoked', 401);
        if (!['progress', 'snapshot', 'done', 'error'].includes(frame.event)) return;
        let payload;
        try { payload = JSON.parse(frame.data); } catch { throw new EventStreamError('stream_invalid'); }
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new EventStreamError('stream_invalid');
        if (frame.event === 'error') {
          const code = safeErrorCode(payload);
          throw new EventStreamError(code, code === 'access_revoked' ? 401 : 0);
        }
        if (frame.event === 'progress') {
          const sequence = Number(frame.id);
          if (!Number.isSafeInteger(sequence) || sequence < 1 || payload.sequence !== sequence) throw new EventStreamError('stream_invalid');
          if (sequence <= last) return;
          onProgress(payload); last = sequence;
        } else if (frame.event === 'snapshot') onSnapshot(payload);
        else { onDone(payload); done = true; }
      });
      const decoder = new TextDecoder();
      reader = response.body.getReader();
      while (!signal.aborted && !done) {
        const part = await reader.read();
        if (part.done) { parser.feed(decoder.decode(), true); break; }
        parser.feed(decoder.decode(part.value, {stream: true}));
      }
      if (done) { onState('finished'); return; }
      // A healthy server deliberately closes its bounded stream. Reopen from last ID.
      failures = 0;
      if (!signal.aborted) await delay(1000, signal);
    } catch (error) {
      if (signal.aborted || error.name === 'AbortError') return;
      if ([401, 403, 404].includes(error.status) || error.code === 'semantic_access_not_configured') throw error;
      if (failures >= backoff.length) throw error;
      onState('retrying');
      await delay(backoff[failures++], signal);
    } finally {
      if (reader) { try { await reader.cancel(); } catch { /* Connection already closed. */ } reader.releaseLock(); }
    }
  }
}
