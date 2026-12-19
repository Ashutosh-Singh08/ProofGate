/**
 * Unified-diff → LSP `TextEdit` conversion.
 *
 * The verified patch is a real `git apply` diff against the repository root,
 * while a `WorkspaceEdit` has to be expressed against the editor buffer. This
 * module parses the diff, applies it to the buffer text with **strict** context
 * matching and returns the edits — or `null` when the buffer no longer matches
 * the code the patch was verified against. Failures are never papered over:
 * `null` means "do not apply anything".
 */

import type { Position, TextEdit } from 'vscode-languageserver';

export interface DiffLine {
  kind: ' ' | '-' | '+' | '\\';
  text: string;
}

export interface DiffHunk {
  oldStart: number;
  oldLines: number;
  newStart: number;
  newLines: number;
  lines: DiffLine[];
}

export interface FilePatch {
  /** Repo-relative POSIX path of the original file. */
  oldPath: string;
  /** Repo-relative POSIX path of the patched file. */
  newPath: string;
  hunks: DiffHunk[];
}

const HUNK_HEADER = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

function stripPrefix(raw: string): string {
  const value = raw.trim().split('\t')[0] ?? '';
  if (value === '/dev/null') return value;
  return value.replace(/^[ab]\//, '');
}

function normalizePath(value: string): string {
  return value.replace(/\\/g, '/').replace(/^\.\//, '');
}

/** Parse a unified diff into per-file patches. Never throws. */
export function parseUnifiedDiff(diff: string): FilePatch[] {
  const lines = diff.replace(/\r\n/g, '\n').split('\n');
  const patches: FilePatch[] = [];
  let current: FilePatch | null = null;
  let hunk: DiffHunk | null = null;

  for (const line of lines) {
    if (line.startsWith('diff --git ')) {
      const match = /^diff --git (\S+) (\S+)$/.exec(line);
      current = {
        oldPath: normalizePath(stripPrefix(match?.[1] ?? '')),
        newPath: normalizePath(stripPrefix(match?.[2] ?? '')),
        hunks: [],
      };
      patches.push(current);
      hunk = null;
      continue;
    }

    const header = HUNK_HEADER.exec(line);
    if (header) {
      if (!current) {
        current = { oldPath: '', newPath: '', hunks: [] };
        patches.push(current);
      }
      hunk = {
        oldStart: Number(header[1]),
        oldLines: header[2] === undefined ? 1 : Number(header[2]),
        newStart: Number(header[3]),
        newLines: header[4] === undefined ? 1 : Number(header[4]),
        lines: [],
      };
      current.hunks.push(hunk);
      continue;
    }

    if (!hunk) {
      if (line.startsWith('--- ') || line.startsWith('+++ ')) {
        if (!current) {
          current = { oldPath: '', newPath: '', hunks: [] };
          patches.push(current);
        }
        if (line.startsWith('--- ')) {
          current.oldPath = normalizePath(stripPrefix(line.slice(4)));
        } else {
          current.newPath = normalizePath(stripPrefix(line.slice(4)));
        }
        continue;
      }
      continue;
    }

    const marker = line[0];
    if (marker === ' ' || marker === '-' || marker === '+' || marker === '\\') {
      hunk.lines.push({ kind: marker, text: line.slice(1) });
    } else if (line.length === 0) {
      // A trailing empty line belongs to the diff framing, not to a hunk.
      continue;
    }
  }

  return patches.filter((patch) => patch.hunks.length > 0);
}

/** The patch for one repo-relative path, or `null`. */
export function selectFilePatch(patches: FilePatch[], filePath: string): FilePatch | null {
  const wanted = normalizePath(filePath);
  return (
    patches.find((patch) => patch.newPath === wanted || patch.oldPath === wanted) ?? null
  );
}

interface SplitText {
  lines: string[];
  eol: string;
  trailingNewline: boolean;
}

function splitText(text: string): SplitText {
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const trailingNewline = text.endsWith('\n');
  const lines = text.split(/\r?\n/);
  if (trailingNewline) lines.pop();
  return { lines, eol, trailingNewline };
}

function joinText(split: SplitText, lines: string[]): string {
  return lines.join(split.eol) + (split.trailingNewline ? split.eol : '');
}

/** A `"\\ No newline at end of file"` marker makes line-based application unsound. */
function hasNewlineMarker(patch: FilePatch): boolean {
  return patch.hunks.some((hunk) => hunk.lines.some((line) => line.kind === '\\'));
}

/** Line-based application: the reference implementation used as a cross-check. */
export function applyPatchToText(original: string, patch: FilePatch): string | null {
  if (hasNewlineMarker(patch)) return null;
  const split = splitText(original);
  const out = [...split.lines];
  // Hunks are ordered; walk backwards so earlier indices stay valid.
  const hunks = [...patch.hunks].sort((a, b) => b.oldStart - a.oldStart);

  for (const hunk of hunks) {
    const startIndex = hunk.oldLines === 0 ? hunk.oldStart : hunk.oldStart - 1;
    if (startIndex < 0 || startIndex > out.length) return null;

    let cursor = startIndex;
    const replacement: string[] = [];
    for (const line of hunk.lines) {
      if (line.kind === '\\') continue;
      if (line.kind === ' ') {
        if (out[cursor] !== line.text) return null;
        replacement.push(line.text);
        cursor += 1;
      } else if (line.kind === '-') {
        if (out[cursor] !== line.text) return null;
        cursor += 1;
      } else {
        replacement.push(line.text);
      }
    }

    out.splice(startIndex, cursor - startIndex, ...replacement);
  }

  return joinText(split, out);
}

/** Absolute offsets of the first character of every line (0-based line index). */
function lineStarts(text: string): number[] {
  const starts = [0];
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) === 10) starts.push(index + 1);
  }
  return starts;
}

function offsetOf(text: string, starts: number[], position: Position): number {
  if (position.line >= starts.length) return text.length;
  return Math.min(starts[position.line]! + position.character, text.length);
}

/** Apply non-overlapping `TextEdit`s (ascending order) to `text`. */
export function applyTextEdits(text: string, edits: TextEdit[]): string {
  const starts = lineStarts(text);
  const resolved = edits
    .map((edit) => ({
      start: offsetOf(text, starts, edit.range.start),
      end: offsetOf(text, starts, edit.range.end),
      newText: edit.newText,
    }))
    .sort((a, b) => a.start - b.start || a.end - b.end);

  let out = '';
  let cursor = 0;
  for (const edit of resolved) {
    if (edit.start < cursor) throw new Error('overlapping text edits');
    out += text.slice(cursor, edit.start) + edit.newText;
    cursor = edit.end;
  }
  return out + text.slice(cursor);
}

/**
 * Convert one file patch into buffer edits for `original`.
 *
 * Returns `null` when the diff does not apply to `original` (stale buffer,
 * wrong file, or a malformed hunk). The result is cross-checked against the
 * line-based application, so a wrong-but-plausible edit can never be emitted.
 */
export function patchToTextEdits(original: string, patch: FilePatch): TextEdit[] | null {
  if (hasNewlineMarker(patch)) return null;
  const split = splitText(original);
  const expected = applyPatchToText(original, patch);
  if (expected === null) return null;

  const edits: TextEdit[] = [];
  for (const hunk of patch.hunks) {
    const startIndex = hunk.oldLines === 0 ? hunk.oldStart : hunk.oldStart - 1;
    if (startIndex < 0) return null;

    let oldCount = 0;
    const newLines: string[] = [];
    for (const line of hunk.lines) {
      if (line.kind === '\\') continue;
      if (line.kind === ' ') {
        oldCount += 1;
        newLines.push(line.text);
      } else if (line.kind === '-') {
        oldCount += 1;
      } else {
        newLines.push(line.text);
      }
    }

    const body = newLines.join(split.eol);

    if (oldCount === 0) {
      // Pure insertion: add whole lines after original line `oldStart`.
      if (startIndex < split.lines.length) {
        edits.push({
          range: { start: { line: startIndex, character: 0 }, end: { line: startIndex, character: 0 } },
          newText: body.length > 0 ? `${body}${split.eol}` : '',
        });
      } else {
        const lastIndex = split.lines.length - 1;
        if (lastIndex < 0) {
          edits.push({
            range: { start: { line: 0, character: 0 }, end: { line: 0, character: 0 } },
            newText: `${body}${split.eol}`,
          });
        } else {
          edits.push({
            range: {
              start: { line: lastIndex, character: split.lines[lastIndex]!.length },
              end: { line: lastIndex, character: split.lines[lastIndex]!.length },
            },
            newText: `${split.eol}${body}`,
          });
        }
      }
      continue;
    }

    const endIndex = startIndex + oldCount - 1;
    if (endIndex >= split.lines.length) return null;

    edits.push({
      range: {
        start: { line: startIndex, character: 0 },
        end: { line: endIndex, character: split.lines[endIndex]!.length },
      },
      newText: body,
    });
  }

  try {
    if (applyTextEdits(original, edits) !== expected) return null;
  } catch {
    return null;
  }

  return edits;
}
