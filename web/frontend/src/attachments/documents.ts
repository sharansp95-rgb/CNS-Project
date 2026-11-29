import { SaxesParser } from "saxes";
import { AttachmentError } from "./fileCrypto";
import { extension, extensions, KINDS } from "./kinds";
import type { Descriptor } from "./descriptor";

const OFFICE = "application/vnd.openxmlformats-officedocument.";
const MAIN_PARTS = new Map([
  ["/word/document.xml", OFFICE + "wordprocessingml.document"],
  ["/ppt/presentation.xml", OFFICE + "presentationml.presentation"],
  ["/xl/workbook.xml", OFFICE + "spreadsheetml.sheet"],
]);
const MANIFEST = "[Content_Types].xml";
const ZIP_LIMITS = KINDS.document.office_zip_limits;
const LEGACY = new Set(["doc", "ppt", "xls"]);
const MACRO = new Set([
  "docm",
  "dotm",
  "pptm",
  "potm",
  "ppsm",
  "xlsm",
  "xltm",
  "xlam",
]);
const utf8 = new TextDecoder("utf-8", { fatal: true });
const zipNames = new TextDecoder("latin1");

function invalid() {
  return new AttachmentError(
    "document_invalid",
    "Unsupported file type or invalid document",
  );
}

function macros() {
  return new AttachmentError(
    "macros",
    "Macro-enabled Office documents are not supported",
  );
}

function zipLimit() {
  return new AttachmentError(
    "document_invalid",
    "Invalid Office document (zip bomb limits exceeded)",
  );
}

const startsWith = (bytes: Uint8Array, signature: number[]) =>
  signature.every((byte, index) => bytes[index] === byte);

function crc32(bytes: Uint8Array): number {
  let crc = -1;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++)
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return ~crc >>> 0;
}

function manifestText(bytes: Uint8Array): string {
  if (startsWith(bytes, [0xff, 0xfe]) || startsWith(bytes, [0x3c, 0]))
    return new TextDecoder("utf-16le", { fatal: true }).decode(bytes);
  if (startsWith(bytes, [0xfe, 0xff]) || startsWith(bytes, [0, 0x3c]))
    return new TextDecoder("utf-16be", { fatal: true }).decode(bytes);
  return utf8.decode(bytes);
}

/** Read only the bounded content-type manifest. Never inflate document parts. */
async function officeMime(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const zip = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const u16 = (at: number) => zip.getUint16(at, true);
  const u32 = (at: number) => zip.getUint32(at, true);
  // End of central directory must end at EOF, allowing for a ZIP comment.
  let end = bytes.length - 22;
  const earliest = Math.max(0, end - 65535);
  while (
    end >= earliest &&
    (u32(end) !== 0x06054b50 || end + 22 + u16(end + 20) !== bytes.length)
  )
    end--;
  if (
    end < earliest ||
    u16(end + 4) ||
    u16(end + 6) ||
    u16(end + 8) !== u16(end + 10)
  )
    throw invalid();
  const start = u32(end + 16);
  if (start + u32(end + 12) !== end) throw invalid();
  const entries = u16(end + 10);
  if (entries > ZIP_LIMITS.entries) throw zipLimit();

  const names = new Set<string>();
  const folded = new Set<string>();
  let manifest: Uint8Array<ArrayBuffer> | undefined;
  let method = 0;
  let size = 0;
  let checksum = 0;
  let offset = start;
  let totalSize = 0;
  for (let entry = 0; entry < entries; entry++) {
    if (offset + 46 > end || u32(offset) !== 0x02014b50 || u16(offset + 34))
      throw invalid();
    const length = u16(offset + 28);
    const next = offset + 46 + length + u16(offset + 30) + u16(offset + 32);
    if (!length || next > end) throw invalid();
    const compressedSize = u32(offset + 20);
    const uncompressedSize = u32(offset + 24);
    totalSize += uncompressedSize;
    if (
      uncompressedSize > ZIP_LIMITS.entry_uncompressed_bytes ||
      totalSize > ZIP_LIMITS.total_uncompressed_bytes ||
      uncompressedSize > compressedSize * ZIP_LIMITS.entry_expansion_ratio
    )
      throw zipLimit();
    const nameBytes = bytes.subarray(offset + 46, offset + 46 + length);
    // Legacy ZIP names are byte strings. All format-identifying names are ASCII.
    const name = zipNames.decode(nameBytes);
    const lower = name.toLowerCase();
    if (lower.split(/[\\/]/).at(-1) === "vbaproject.bin") throw macros();
    if (folded.has(lower) || name.includes("\0")) throw invalid();
    folded.add(lower);
    names.add(name);
    const local = u32(offset + 42);
    const flags = u16(offset + 8);
    const compression = u16(offset + 10);
    if (
      local + 30 + length > start ||
      u32(local) !== 0x04034b50 ||
      u16(local + 6) !== flags ||
      flags & 1 ||
      u16(local + 8) !== compression ||
      u16(local + 26) !== length ||
      !nameBytes.every((byte, i) => bytes[local + 30 + i] === byte)
    )
      throw invalid();
    const content = local + 30 + length + u16(local + 28);
    const stop = content + compressedSize;
    if (stop > start) throw invalid();
    if (name === MANIFEST) {
      method = compression;
      size = uncompressedSize;
      checksum = u32(offset + 16);
      if (size > ZIP_LIMITS.manifest_uncompressed_bytes) throw zipLimit();
      if (![0, 8].includes(method)) throw invalid();
      manifest = bytes.subarray(content, stop);
    }
    offset = next;
  }
  if (offset !== end || !manifest) throw invalid();

  const xml = new Uint8Array(size);
  if (method === 0) {
    if (manifest.length !== size) throw invalid();
    xml.set(manifest);
  } else {
    // A forged uncompressed size cannot cause a large burst of buffered output.
    const compressed = manifest;
    let cursor = 0;
    const reader = new ReadableStream<Uint8Array<ArrayBuffer>>({
      pull(controller) {
        if (cursor === compressed.length) return controller.close();
        const next = Math.min(cursor + 1024, compressed.length);
        controller.enqueue(compressed.subarray(cursor, next));
        cursor = next;
      },
    })
      .pipeThrough(new DecompressionStream("deflate-raw"))
      .getReader();
    let written = 0;
    try {
      for (;;) {
        const part = await reader.read();
        if (part.done) break;
        if (written + part.value.length > size) throw invalid();
        xml.set(part.value, written);
        written += part.value.length;
      }
      if (written !== size) throw invalid();
    } finally {
      await reader.cancel();
    }
  }
  if (crc32(xml) !== checksum) throw invalid();

  const mains: string[] = [];
  let depth = 0;
  const parser = new SaxesParser({ xmlns: true });
  parser.on("doctype", () => {
    throw invalid();
  });
  parser.on("opentag", ({ local, attributes }) => {
    depth++;
    if (depth === 1 && local !== "Types") throw invalid();
    if (depth !== 2) return;
    const contentType = attributes.ContentType?.value ?? "";
    if (contentType.toLowerCase().includes("macroenabled")) throw macros();
    const path = attributes.PartName?.value ?? "";
    const mime = MAIN_PARTS.get(path);
    if (local === "Override" && mime) {
      if (contentType !== mime + ".main+xml" || !names.has(path.slice(1)))
        throw invalid();
      mains.push(mime);
    }
  });
  parser.on("closetag", () => {
    depth--;
  });
  parser.write(manifestText(xml)).close();
  if (mains.length !== 1) throw invalid();
  return mains[0];
}

function legacy() {
  return new AttachmentError(
    "legacy_office",
    "Legacy Office files (.doc, .ppt, .xls) are not supported",
  );
}

export function checkOfficeExtension(ext: string) {
  if (LEGACY.has(ext)) throw legacy();
  if (MACRO.has(ext)) throw macros();
}

export async function sniffDocument(
  bytes: Uint8Array<ArrayBuffer>,
  name: string,
): Promise<string> {
  const ext = extension(name);
  checkOfficeExtension(ext);
  if (startsWith(bytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))
    throw legacy();
  if (startsWith(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d]))
    return "application/pdf";
  try {
    if (startsWith(bytes, [0x50, 0x4b, 0x03, 0x04]))
      return await officeMime(bytes);
    if (
      !bytes.length ||
      bytes.includes(0) ||
      startsWith(bytes, [0x4d, 0x5a]) ||
      startsWith(bytes, [0x7f, 0x45, 0x4c, 0x46])
    )
      throw invalid();
    utf8.decode(bytes);
    return ext === "csv" ? "text/csv" : "text/plain";
  } catch (error) {
    if (error instanceof AttachmentError) throw error;
    throw invalid();
  }
}

export async function verifyDocumentPlaintext(
  bytes: Uint8Array<ArrayBuffer>,
  descriptor: Pick<Descriptor, "name" | "mime">,
): Promise<string> {
  try {
    const mime = await sniffDocument(bytes, descriptor.name);
    const allowed = extensions("document", mime);
    if (
      mime === descriptor.mime &&
      allowed.includes(extension(descriptor.name))
    )
      return allowed[0];
  } catch (error) {
    if (
      !(error instanceof AttachmentError) ||
      error.code !== "document_invalid"
    )
      throw error;
  }
  throw new AttachmentError(
    "type",
    "Attachment rejected: content does not match its declared type",
  );
}
