/**
 * Browser-side SSE reader.
 *
 * `EventSource` cannot show an HTTP status or the documented
 * `{ error: { code, message } }` body, so the verification runner reads the
 * stream with `fetch` instead: a 401/403 from the server is then a real, and
 * visible, error instead of a silent "connection closed".
 */

import { parseSSEFrame } from './sse';

export interface SSEFrame {
  event: string;
  data: string;
}

export async function readSseStream(
  response: Response,
  onFrame: (frame: SSEFrame) => void,
  signal?: AbortSignal,
): Promise<void> {
  const body = response.body;
  if (!body) throw new Error('the server sent no stream body');

  const reader = body.getReader();
  const decoder = new TextDecoder();
  const separator = /\r?\n\r?\n/;
  let buffer = '';

  const flush = (raw: string): void => {
    const frame = parseSSEFrame(raw);
    if (frame) onFrame(frame);
  };

  try {
    for (;;) {
      if (signal?.aborted) break;
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let match = separator.exec(buffer);
      while (match) {
        const raw = buffer.slice(0, match.index);
        buffer = buffer.slice(match.index + match[0].length);
        flush(raw);
        match = separator.exec(buffer);
      }
    }
    buffer += decoder.decode();
    if (buffer.trim().length > 0) flush(buffer);
  } finally {
    try {
      await reader.cancel();
    } catch {
      /* stream already closed */
    }
  }
}
