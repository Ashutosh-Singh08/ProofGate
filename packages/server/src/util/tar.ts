import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

/**
 * Minimal `.tar.gz` reader.
 *
 * The server has no tar dependency, and installing one is out of scope for
 * this milestone, so this implements exactly what a GitHub source tarball
 * needs: ustar regular files and directories, GNU long names and the
 * `stripComponents` convention. Symlinks, hard links, devices and pax
 * extended headers are skipped (counted in `skipped`) rather than half-read.
 */

export interface TarEntry {
  name: string;
  type: 'file' | 'dir' | 'skipped';
  size: number;
  /** Offset of the entry payload inside the uncompressed tar buffer. */
  offset: number;
}

export interface ExtractResult {
  files: number;
  directories: number;
  bytes: number;
  skipped: string[];
}

export interface ExtractOptions {
  /** Drop the first N path components (GitHub tarballs have a single root dir). */
  stripComponents?: number;
  maxFileBytes?: number;
  maxTotalBytes?: number;
}

const BLOCK = 512;
const DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024;

function readString(buffer: Buffer, offset: number, length: number): string {
  const slice = buffer.subarray(offset, offset + length);
  const end = slice.indexOf(0);
  return slice.subarray(0, end === -1 ? slice.length : end).toString('utf8');
}

function readSize(buffer: Buffer, offset: number, length: number): number {
  const field = buffer.subarray(offset, offset + length);
  // GNU base-256 encoding for large values.
  if ((field[0] ?? 0) & 0x80) {
    let value = 0;
    for (let index = 1; index < field.length; index += 1) {
      value = value * 256 + (field[index] ?? 0);
    }
    return value;
  }
  const text = readString(buffer, offset, length).trim();
  if (text.length === 0) return 0;
  const parsed = Number.parseInt(text, 8);
  return Number.isFinite(parsed) ? parsed : 0;
}

/** Parse every entry of an uncompressed tar buffer. */
export function readTarEntries(buffer: Buffer): TarEntry[] {
  const entries: TarEntry[] = [];
  let offset = 0;
  let pendingLongName: string | null = null;

  while (offset + BLOCK <= buffer.length) {
    const header = buffer.subarray(offset, offset + BLOCK);
    // Two consecutive zero blocks terminate the archive.
    if (header.every((byte) => byte === 0)) break;

    const name = readString(header, 0, 100);
    const prefix = readString(header, 345, 155);
    const size = readSize(header, 124, 12);
    const typeFlag = header.readUInt8(156) === 0 ? '0' : String.fromCharCode(header.readUInt8(156));
    const dataOffset = offset + BLOCK;

    let fullName = prefix.length > 0 ? `${prefix}/${name}` : name;
    if (pendingLongName !== null) {
      fullName = pendingLongName;
      pendingLongName = null;
    }

    if (typeFlag === 'L') {
      pendingLongName = buffer.subarray(dataOffset, dataOffset + size).toString('utf8').replace(/\0+$/, '');
      offset = dataOffset + Math.ceil(size / BLOCK) * BLOCK;
      continue;
    }

    const type: TarEntry['type'] =
      typeFlag === '0' || typeFlag === '7' ? 'file' : typeFlag === '5' ? 'dir' : 'skipped';

    entries.push({ name: fullName, type, size, offset: dataOffset });

    offset = dataOffset + Math.ceil(size / BLOCK) * BLOCK;
  }

  return entries;
}

function safeTarget(destDir: string, entryName: string, stripComponents: number): string | null {
  const normalized = entryName.replace(/\\/g, '/');
  if (normalized.startsWith('/')) return null;
  const parts = normalized.split('/').filter((part) => part.length > 0 && part !== '.');
  const kept = parts.slice(stripComponents);
  if (kept.length === 0) return null;
  if (kept.some((part) => part === '..')) return null;
  if (/^[A-Za-z]:$/.test(kept[0] ?? '')) return null;

  const target = path.join(destDir, ...kept);
  const relative = path.relative(destDir, target);
  if (relative.startsWith('..') || path.isAbsolute(relative)) return null;
  return target;
}

/** Extract a gzipped tarball into `destDir`. Never writes outside `destDir`. */
export function extractTarGz(gzipped: Buffer, destDir: string, options: ExtractOptions = {}): ExtractResult {
  const stripComponents = options.stripComponents ?? 0;
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;

  const tar = zlib.gunzipSync(gzipped);
  const entries = readTarEntries(tar);

  fs.mkdirSync(destDir, { recursive: true });

  const result: ExtractResult = { files: 0, directories: 0, bytes: 0, skipped: [] };

  for (const entry of entries) {
    if (entry.type === 'skipped') {
      result.skipped.push(entry.name);
      continue;
    }

    const target = safeTarget(destDir, entry.name, stripComponents);
    if (target === null) {
      result.skipped.push(entry.name);
      continue;
    }

    if (entry.type === 'dir') {
      fs.mkdirSync(target, { recursive: true });
      result.directories += 1;
      continue;
    }

    if (entry.size > maxFileBytes) {
      result.skipped.push(entry.name);
      continue;
    }
    if (result.bytes + entry.size > maxTotalBytes) {
      throw new Error(`tarball exceeds the ${maxTotalBytes} byte extraction budget`);
    }

    fs.mkdirSync(path.dirname(target), { recursive: true });
    const payload = tar.subarray(entry.offset, entry.offset + entry.size);
    fs.writeFileSync(target, payload);
    result.files += 1;
    result.bytes += entry.size;
  }

  return result;
}
