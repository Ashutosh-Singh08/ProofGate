import { describe, expect, it } from 'vitest';
import {
  initialVerificationStreamState,
  isTerminalPhase,
  parseSSEFrame,
  parseSSEProgressEvent,
  reduceRawSSEData,
  reduceVerificationEvent,
} from '../src/lib/sse';
import { readSseStream } from '../src/lib/sse-client';

const event = (phase: string, progress: number, message: string) =>
  JSON.stringify({
    scanId: 'scan-1',
    findingId: 'finding-1',
    phase,
    progress,
    message,
    ts: '2026-06-01T10:00:00.000Z',
  });

describe('parseSSEProgressEvent', () => {
  it('accepts the documented payload', () => {
    const parsed = parseSSEProgressEvent(event('exploit', 40, 'exploit test must fail'));
    expect(parsed).toMatchObject({ scanId: 'scan-1', phase: 'exploit', progress: 40 });
  });

  it('rejects payloads that are not SSEProgressEvent', () => {
    expect(parseSSEProgressEvent('')).toBeNull();
    expect(parseSSEProgressEvent('not json')).toBeNull();
    expect(parseSSEProgressEvent(JSON.stringify({ scanId: 's', phase: 'nope' }))).toBeNull();
    expect(
      parseSSEProgressEvent(JSON.stringify({ scanId: 's', phase: 'done', progress: 140, message: 'x', ts: 't' })),
    ).toBeNull();
  });
});

describe('stream state', () => {
  it('accumulates events, never loses progress and marks terminal phases', () => {
    let state = initialVerificationStreamState();
    state = reduceRawSSEData(state, event('queued', 5, 'queued'));
    state = reduceRawSSEData(state, event('exploit', 40, 'exploit'));
    state = reduceRawSSEData(state, event('patch', 30, 'patched'));

    expect(state.events).toHaveLength(3);
    expect(state.progress).toBe(40);
    expect(state.phase).toBe('patch');
    expect(state.terminal).toBe(false);

    state = reduceRawSSEData(state, event('done', 100, 'finished'));
    expect(state.terminal).toBe(true);
    expect(isTerminalPhase('error')).toBe(true);
    expect(isTerminalPhase('verify')).toBe(false);
  });

  it('keeps unknown payloads instead of inventing progress', () => {
    const state = reduceRawSSEData(initialVerificationStreamState(), 'garbage');
    expect(state.unparsed).toEqual(['garbage']);
    expect(state.events).toHaveLength(0);
  });

  it('reduces a parsed event directly', () => {
    const parsed = parseSSEProgressEvent(event('done', 100, 'done'));
    expect(parsed).not.toBeNull();
    const state = reduceVerificationEvent(initialVerificationStreamState(), parsed!);
    expect(state.terminal).toBe(true);
  });
});

describe('parseSSEFrame', () => {
  it('reads event names, multi-line data and ignores comments', () => {
    expect(parseSSEFrame('event: progress\ndata: {"a":1}')).toEqual({
      event: 'progress',
      data: '{"a":1}',
    });
    expect(parseSSEFrame(': keep-alive\ndata: line1\ndata: line2')).toEqual({
      event: 'message',
      data: 'line1\nline2',
    });
    expect(parseSSEFrame('')).toBeNull();
  });
});

describe('readSseStream', () => {
  it('emits one frame per event, including a frame split across chunks', async () => {
    const chunks = ['event: message\ndata: {"a":', '1}\n\ndata: {"b":2}\n\n'];
    const response = new Response(
      new ReadableStream<Uint8Array>({
        start(controller) {
          for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk));
          controller.close();
        },
      }),
    );

    const frames: Array<{ event: string; data: string }> = [];
    await readSseStream(response, (frame) => frames.push(frame));

    expect(frames).toEqual([
      { event: 'message', data: '{"a":1}' },
      { event: 'message', data: '{"b":2}' },
    ]);
  });
});
