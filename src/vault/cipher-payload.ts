import { encryptSymmetricString } from "../crypto/bitwarden-crypto";

export interface WriteField {
  name: string;
  value: string;
  hidden: boolean;
}

export function property(source: Record<string, unknown>, pascal: string, camel: string): unknown {
  return source[pascal] ?? source[camel];
}

export function stringProperty(source: Record<string, unknown>, pascal: string, camel: string) {
  const value = property(source, pascal, camel);
  return typeof value === "string" ? value : undefined;
}

export function numberProperty(source: Record<string, unknown>, pascal: string, camel: string) {
  const value = property(source, pascal, camel);
  return typeof value === "number" ? value : undefined;
}

export function recordProperty(source: Record<string, unknown>, pascal: string, camel: string) {
  const value = property(source, pascal, camel);
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

export function cleanWriteFields(fields: WriteField[] | undefined): WriteField[] {
  return (fields ?? [])
    .map((field) => ({ name: field.name.trim(), value: field.value, hidden: field.hidden }))
    .filter((field) => field.name || field.value);
}

export async function encryptedFields(fields: WriteField[], key: Uint8Array) {
  const encrypted = [];
  for (const field of fields) {
    encrypted.push({
      name: field.name ? await encryptSymmetricString(field.name, key) : null,
      value: field.value ? await encryptSymmetricString(field.value, key) : null,
      type: field.hidden ? 1 : 0,
    });
  }
  return encrypted;
}
