/* POST-backed Server-Sent Events for local scan progress with abort support. */
window.WebGuardLive = {
  _controller: null,
  cancel() {
    if (this._controller) {
      this._controller.abort();
      this._controller = null;
    }
  },
  async runForm(form, endpoint, handlers = {}) {
    this.cancel();
    const controller = new AbortController();
    this._controller = controller;
    const submitters = [...form.querySelectorAll('button[type="submit"],input[type="submit"]')];
    submitters.forEach(button => { button.disabled = true; });
    handlers.onStart?.();
    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        body: new FormData(form),
        headers: { Accept: 'text/event-stream' },
        signal: controller.signal
      });
      if (!response.ok || !response.body) {
        const message = await response.text();
        throw new Error(message || `Scan request failed (${response.status})`);
      }
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let finished = false;
      while (!finished) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, '\n');
        let boundary;
        while ((boundary = buffer.indexOf('\n\n')) >= 0) {
          const frame = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);
          const data = frame.split('\n').filter(line => line.startsWith('data:')).map(line => line.slice(5).trim()).join('\n');
          if (!data) continue;
          const event = JSON.parse(data);
          if (event.type === 'update') handlers.onUpdate?.(event.payload || {});
          else if (event.type === 'complete') { handlers.onComplete?.(event.payload || {}); finished = true; break; }
          else if (event.type === 'error') { throw new Error(event.payload?.message || 'Scan failed.'); }
        }
      }
      if (!finished) throw new Error('The live scan connection ended before a final result arrived.');
    } catch (error) {
      if (error.name === 'AbortError') {
        handlers.onError?.(new Error('Scan cancelled by user.'));
      } else {
        handlers.onError?.(error);
      }
    } finally {
      if (this._controller === controller) this._controller = null;
      submitters.forEach(button => { button.disabled = false; });
      handlers.onFinally?.();
    }
  }
};
