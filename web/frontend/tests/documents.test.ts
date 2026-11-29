import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import fixtures from "../../../tests/fixtures/document_attachments.json";
import {
  sniffDocument,
  verifyDocumentPlaintext,
} from "../src/attachments/documents";
import {
  encodeDescriptor,
  parseDescriptor,
  PREFIX,
  type Descriptor,
} from "../src/attachments/descriptor";
import { encryptFile } from "../src/attachments/fileCrypto";
import { ATTACHMENT_ACCEPT, KINDS } from "../src/attachments/kinds";

it("keeps the browser and Python attachment allowlists byte-identical", () => {
  const read = (path: string) =>
    readFileSync(new URL(path, import.meta.url), "utf8");
  expect(read("../src/attachments/attachment_kinds.json")).toBe(
    read("../../../crypto_engine/attachment_kinds.json"),
  );
  expect(ATTACHMENT_ACCEPT.split(",")).toEqual(
    expect.arrayContaining([".pdf", ".docx", ".pptx", ".xlsx", ".txt", ".csv"]),
  );
});

describe("shared document fixtures", () => {
  for (const { name, mime, bytes, code } of fixtures) {
    it(name, async () => {
      const data = Uint8Array.from(Buffer.from(bytes, "base64"));
      if (code) {
        await expect(
          verifyDocumentPlaintext(data, { name, mime }),
        ).rejects.toMatchObject({
          code: ["document_invalid", "content_mismatch"].includes(code)
            ? "type"
            : code,
        });
      } else {
        expect(await sniffDocument(data, name)).toBe(mime);
        expect(await verifyDocumentPlaintext(data, { name, mime })).toBe(
          name.split(".").at(-1),
        );
        const { secrets } = await encryptFile(data);
        const d: Descriptor = {
          ...secrets,
          name,
          mime,
          v: 1,
          kind: "document",
          thumb: null,
        };
        expect(parseDescriptor(encodeDescriptor(d))).toEqual(d);
        for (const extra of [
          { thumb: undefined },
          { thumb: "AAAA" },
          { name: "wrong.exe" },
          { name: "." + name.split(".").at(-1) },
          { mime: "image/png" },
          { kind: "video" },
        ]) {
          expect(
            parseDescriptor(PREFIX + JSON.stringify({ ...d, ...extra })),
          ).toBeNull();
        }
      }
    });
  }
});

it.each([
  [".doc", "legacy_office"],
  [".ppt", "legacy_office"],
  [".xls", "legacy_office"],
  [".docm", "macros"],
  [".pptm", "macros"],
  [".xlsm", "macros"],
])("rejects a forbidden extension %s", async (suffix, code) => {
  await expect(
    sniffDocument(new TextEncoder().encode("%PDF-1.7"), "file" + suffix),
  ).rejects.toMatchObject({ code });
});

it.each([
  ["entries", 1],
  ["total_uncompressed_bytes", 8],
  ["entry_uncompressed_bytes", 8],
  ["manifest_uncompressed_bytes", 8],
  ["entry_expansion_ratio", 1],
] as const)("refuses OOXML beyond the %s limit", async (key, value) => {
  const limits = KINDS.document.office_zip_limits;
  const original = limits[key];
  const { bytes, name, mime } = fixtures.find(
    ({ name }) => name === "report.docx",
  )!;
  const data = Uint8Array.from(Buffer.from(bytes, "base64"));
  expect(await sniffDocument(data, name)).toBe(mime);
  limits[key] = value;
  try {
    await expect(sniffDocument(data, name)).rejects.toThrow(
      "Invalid Office document (zip bomb limits exceeded)",
    );
  } finally {
    limits[key] = original;
  }
});
