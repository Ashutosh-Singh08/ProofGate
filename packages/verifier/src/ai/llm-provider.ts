import {
  AdvisoryResultSchema,
  FixProposalSchema,
  RepoConfigSuggestionSchema,
  type AdvisoryResult,
  type ASTSlice,
  type FixProposal,
  type LLMProvider,
  type RepoConfigSuggestion,
} from '@proofgate/types';

/** PRD: an LLM call must never hold the pipeline longer than 8 seconds. */
export const DEFAULT_LLM_TIMEOUT_MS = 8_000;

export class LLMError extends Error {
  readonly reason: unknown;

  constructor(message: string, reason?: unknown) {
    super(message);
    this.name = 'LLMError';
    this.reason = reason;
  }
}

export interface ProviderOptions {
  timeoutMs?: number;
  /** Injected for tests; defaults to global `fetch`. */
  fetchImpl?: typeof fetch;
}

export interface OllamaOptions extends ProviderOptions {
  baseUrl?: string;
  model?: string;
}

export interface GeminiOptions extends ProviderOptions {
  apiKey: string;
  model?: string;
  baseUrl?: string;
}

export const ADVISORY_FALLBACK: AdvisoryResult = {
  explanation: 'No AI explanation is available for this finding.',
  escalateToHuman: true,
  confidenceNote: 'The deterministic evidence above is the whole case; treat the AI layer as absent.',
};

export const EMPTY_FIX: FixProposal = {
  diff: '',
  rationale: 'No LLM provider is configured, so no patch could be synthesised.',
  exploitTest: '',
  confidence: 'low',
};

/** Extract the first balanced JSON object from a model response. */
export function parseJsonObject(text: string): unknown {
  const trimmed = text.trim();
  const fenced = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
  const candidate = fenced ? fenced[1]! : trimmed;

  const start = candidate.indexOf('{');
  if (start === -1) throw new LLMError('model response contained no JSON object');

  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = start; index < candidate.length; index += 1) {
    const char = candidate[index]!;
    if (inString) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') inString = true;
    else if (char === '{') depth += 1;
    else if (char === '}') {
      depth -= 1;
      if (depth === 0) {
        try {
          return JSON.parse(candidate.slice(start, index + 1));
        } catch (error) {
          throw new LLMError('model response contained malformed JSON', error);
        }
      }
    }
  }
  throw new LLMError('model response contained an unbalanced JSON object');
}

export function validateAdvisory(raw: unknown): AdvisoryResult {
  const parsed = AdvisoryResultSchema.safeParse(raw);
  if (!parsed.success) {
    throw new LLMError(`advisory rejected by schema: ${parsed.error.issues.map((issue) => issue.message).join('; ')}`);
  }
  return parsed.data as AdvisoryResult;
}

export function validateFix(raw: unknown): FixProposal {
  const parsed = FixProposalSchema.safeParse(raw);
  if (!parsed.success) {
    throw new LLMError(`fix proposal rejected by schema: ${parsed.error.issues.map((issue) => issue.message).join('; ')}`);
  }
  return parsed.data as FixProposal;
}

export function validateRepoProfile(raw: unknown): RepoConfigSuggestion {
  const parsed = RepoConfigSuggestionSchema.safeParse(raw);
  if (!parsed.success) {
    throw new LLMError(`repo profile rejected by schema: ${parsed.error.issues.map((issue) => issue.message).join('; ')}`);
  }
  return parsed.data as RepoConfigSuggestion;
}

export function explainPrompt(slice: ASTSlice): string {
  return [
    'You are a security reviewer. Explain this finding to the developer who owns the code.',
    'Return ONLY a JSON object with exactly these keys:',
    '{"explanation": string, "escalateToHuman": boolean, "confidenceNote": string}',
    'You may NOT suppress the finding, change its severity or change the gate decision;',
    'those fields do not exist and any attempt to add them is rejected.',
    '',
    `File: ${slice.filePath}:${slice.startLine}-${slice.endLine}`,
    slice.routePath ? `Route: ${slice.routePath}` : '',
    '',
    'Source:',
    slice.source,
    slice.context ? `\nContext:\n${slice.context}` : '',
  ]
    .filter(Boolean)
    .join('\n');
}

export function fixPrompt(slice: ASTSlice, previousErrors: string[] = []): string {
  return [
    'You are a security engineer fixing a vulnerability in a JavaScript/TypeScript backend.',
    'Return ONLY a JSON object with exactly these keys:',
    '{"diff": string, "rationale": string, "exploitTest": string, "confidence": "high"|"medium"|"low"}',
    '`diff` must be a unified diff against the repository (git apply format, paths relative to the repo root).',
    '`exploitTest` must be a self-contained `node --test` file that FAILS on the vulnerable code and PASSES after your diff.',
    'The exploit test is written to `.proofgate/verify/exploit.test.js`, so relative requires must climb two directories (`../../src/...`).',
    'Do not add a "suppress" field or any instruction to change the severity: the gate decides that.',
    '',
    `File: ${slice.filePath}:${slice.startLine}-${slice.endLine}`,
    slice.routePath ? `Route: ${slice.routePath}` : '',
    '',
    'Source:',
    slice.source,
    slice.context ? `\nContext:\n${slice.context}` : '',
    previousErrors.length > 0 ? `\nPrevious attempts failed with:\n${previousErrors.join('\n---\n')}` : '',
  ]
    .filter(Boolean)
    .join('\n');
}

export function profilePrompt(files: Array<{ filePath: string; source: string }>): string {
  const body = files
    .slice(0, 20)
    .map((file) => `// ${file.filePath}\n${file.source.slice(0, 4000)}`)
    .join('\n\n');
  return [
    'Identify the authentication middleware names and sanitizer helpers used in this repository.',
    'Return ONLY a JSON object with exactly these keys:',
    '{"authMiddleware": string[], "sanitizerCalls": string[], "notes": string[]}',
    '',
    body,
  ].join('\n');
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new LLMError(`${label} timed out after ${timeoutMs}ms`)), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function postJson(url: string, body: unknown, options: ProviderOptions & { headers?: Record<string, string> }): Promise<unknown> {
  const doFetch = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_LLM_TIMEOUT_MS;

  const call = (async (): Promise<unknown> => {
    let response: Response;
    try {
      response = await doFetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(options.headers ?? {}) },
        body: JSON.stringify(body),
      });
    } catch (error) {
      throw new LLMError(`request failed: ${(error as Error).message}`, error);
    }
    if (!response.ok) {
      throw new LLMError(`provider responded ${response.status}`);
    }
    try {
      return (await response.json()) as unknown;
    } catch (error) {
      throw new LLMError('provider returned a non-JSON body', error);
    }
  })();

  return withTimeout(call, timeoutMs, 'LLM request');
}

/** No network, no model: the safe default. */
export class DisabledProvider implements LLMProvider {
  readonly name = 'disabled';

  async explainFinding(): Promise<AdvisoryResult> {
    return { ...ADVISORY_FALLBACK };
  }

  async synthesizeFix(): Promise<FixProposal> {
    return { ...EMPTY_FIX };
  }

  async profileRepo(): Promise<RepoConfigSuggestion> {
    return { authMiddleware: [], sanitizerCalls: [], notes: ['LLM provider is disabled; no repository profile was produced.'] };
  }
}

/** Local Ollama (`POST /api/generate`, JSON mode). */
export class OllamaProvider implements LLMProvider {
  readonly name = 'ollama';
  private readonly baseUrl: string;
  private readonly model: string;
  private readonly options: ProviderOptions;

  constructor(options: OllamaOptions = {}) {
    this.baseUrl = (options.baseUrl ?? process.env.OLLAMA_HOST ?? 'http://127.0.0.1:11434').replace(/\/+$/, '');
    this.model = options.model ?? process.env.OLLAMA_MODEL ?? 'llama3.1';
    this.options = options;
  }

  private async generate(prompt: string): Promise<unknown> {
    const payload = (await postJson(`${this.baseUrl}/api/generate`, { model: this.model, prompt, format: 'json', stream: false }, this.options)) as {
      response?: unknown;
    };
    if (typeof payload?.response !== 'string') throw new LLMError('Ollama response had no `response` string');
    return parseJsonObject(payload.response);
  }

  async explainFinding(slice: ASTSlice): Promise<AdvisoryResult> {
    return validateAdvisory(await this.generate(explainPrompt(slice)));
  }

  async synthesizeFix(slice: ASTSlice): Promise<FixProposal> {
    return validateFix(await this.generate(fixPrompt(slice)));
  }

  async profileRepo(files: Array<{ filePath: string; source: string }>): Promise<RepoConfigSuggestion> {
    return validateRepoProfile(await this.generate(profilePrompt(files)));
  }
}

/** Google Gemini (`generateContent` with JSON output). */
export class GeminiProvider implements LLMProvider {
  readonly name = 'gemini';
  private readonly apiKey: string;
  private readonly model: string;
  private readonly baseUrl: string;
  private readonly options: ProviderOptions;

  constructor(options: GeminiOptions) {
    if (!options.apiKey) throw new Error('GeminiProvider requires an API key');
    this.apiKey = options.apiKey;
    this.model = options.model ?? process.env.GEMINI_MODEL ?? 'gemini-2.0-flash';
    this.baseUrl = (options.baseUrl ?? 'https://generativelanguage.googleapis.com/v1beta').replace(/\/+$/, '');
    this.options = options;
  }

  private async generate(prompt: string): Promise<unknown> {
    const payload = (await postJson(
      `${this.baseUrl}/models/${encodeURIComponent(this.model)}:generateContent?key=${encodeURIComponent(this.apiKey)}`,
      {
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: { responseMimeType: 'application/json', temperature: 0 },
      },
      this.options,
    )) as { candidates?: Array<{ content?: { parts?: Array<{ text?: unknown }> } }> };

    const text = payload?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (typeof text !== 'string') throw new LLMError('Gemini response had no candidate text');
    return parseJsonObject(text);
  }

  async explainFinding(slice: ASTSlice): Promise<AdvisoryResult> {
    return validateAdvisory(await this.generate(explainPrompt(slice)));
  }

  async synthesizeFix(slice: ASTSlice): Promise<FixProposal> {
    return validateFix(await this.generate(fixPrompt(slice)));
  }

  async profileRepo(files: Array<{ filePath: string; source: string }>): Promise<RepoConfigSuggestion> {
    return validateRepoProfile(await this.generate(profilePrompt(files)));
  }
}

export type ProviderKind = 'disabled' | 'ollama' | 'gemini';

/** Build a provider from environment variables; never throws for `disabled`. */
export function createProvider(kind: ProviderKind | undefined = process.env.PROOFGATE_LLM as ProviderKind | undefined): LLMProvider {
  if (kind === 'ollama') return new OllamaProvider();
  if (kind === 'gemini') {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) throw new Error('PROOFGATE_LLM=gemini requires GEMINI_API_KEY');
    return new GeminiProvider({ apiKey });
  }
  return new DisabledProvider();
}
