import kinds from "./attachment_kinds.json";

const { _comment, ...specs } = kinds;
export const KINDS = specs;
export type Kind = keyof typeof KINDS;

export function isKind(value: unknown): value is Kind {
  return typeof value === "string" && Object.hasOwn(KINDS, value);
}

export function extensions(kind: Kind, mime: string): readonly string[] {
  const mimes: Record<string, string[]> = KINDS[kind].mimes;
  return Object.hasOwn(mimes, mime) ? mimes[mime] : [];
}

export function extension(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

export const ATTACHMENT_ACCEPT = Object.values(KINDS)
  .flatMap(({ mimes }) =>
    Object.entries(mimes).flatMap(([mime, ext]) => [
      mime,
      ...ext.map((value: string) => "." + value),
    ]),
  )
  .join(",");

export const DOCUMENT_EXTENSIONS = new Set(
  Object.values(KINDS.document.mimes).flat(),
);
