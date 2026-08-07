import {
  decryptSymmetricBytes,
  encryptSymmetricString,
  sha256Base64,
} from "../crypto/bitwarden-crypto";
import {
  cleanWriteFields,
  encryptedFields,
  numberProperty,
  property,
  recordProperty,
  stringProperty,
  type WriteField,
} from "./cipher-payload";
import type { OrganizationKey } from "./models";

export type { OrganizationKey } from "./models";

export interface LoginWriteUri {
  uri: string;
  match?: number;
}

export type LoginWriteField = WriteField;

export interface LoginWriteInput {
  name: string;
  username: string;
  password: string;
  totp?: string;
  uris: LoginWriteUri[];
  notes?: string;
  favorite?: boolean;
  folderId?: string | null;
  fields?: LoginWriteField[];
  organizationId?: string | null;
  collectionIds?: string[];
}

export async function createEncryptedLogin(
  input: LoginWriteInput,
  userKey: Uint8Array,
  organization?: OrganizationKey,
): Promise<Record<string, unknown>> {
  const clean = validateLoginInput(input);
  const baseKey = organization ? organization.key : userKey;
  // Vaultwarden does not persist a per-item "Key" wrapper on cipher creation (unlike
  // official Bitwarden servers with key-rotation-v2), so fields are encrypted directly
  // with the account/organization key instead of a discarded random item key.
  return {
    type: 1,
    folderId: clean.folderId,
    organizationId: organization?.organizationId ?? null,
    key: null,
    name: await encryptSymmetricString(clean.name, baseKey),
    notes: clean.notes ? await encryptSymmetricString(clean.notes, baseKey) : null,
    favorite: clean.favorite,
    reprompt: 0,
    fields: await encryptedFields(clean.fields, baseKey),
    passwordHistory: [],
    login: await encryptedLogin(clean, baseKey),
  };
}

export async function updateEncryptedLogin(
  rawCipher: Record<string, unknown>,
  input: LoginWriteInput,
  userKey: Uint8Array,
): Promise<Record<string, unknown>> {
  const clean = validateLoginInput(input);
  if (property(rawCipher, "OrganizationId", "organizationId")) {
    throw new Error("Editing organization-owned logins is not supported in this MVP.");
  }
  const encryptedKey = stringProperty(rawCipher, "Key", "key");
  const itemKey = encryptedKey ? await decryptSymmetricBytes(encryptedKey, userKey) : userKey;
  try {
    const rawLogin = recordProperty(rawCipher, "Login", "login") ?? {};
    return {
      type: numberProperty(rawCipher, "Type", "type") ?? 1,
      folderId: clean.folderId,
      organizationId: null,
      key: encryptedKey ?? null,
      name: await encryptSymmetricString(clean.name, itemKey),
      notes: clean.notes ? await encryptSymmetricString(clean.notes, itemKey) : null,
      favorite: clean.favorite,
      reprompt: numberProperty(rawCipher, "Reprompt", "reprompt") ?? 0,
      fields: await encryptedFields(clean.fields, itemKey),
      passwordHistory: property(rawCipher, "PasswordHistory", "passwordHistory") ?? [],
      attachments: property(rawCipher, "Attachments", "attachments") ?? null,
      lastKnownRevisionDate: property(rawCipher, "RevisionDate", "revisionDate") ?? null,
      login: {
        ...rawLogin,
        ...(await encryptedLogin(clean, itemKey)),
        fido2Credentials: property(rawLogin, "Fido2Credentials", "fido2Credentials") ?? [],
        autofillOnPageLoad: property(rawLogin, "AutofillOnPageLoad", "autofillOnPageLoad") ?? null,
        passwordRevisionDate: property(rawLogin, "PasswordRevisionDate", "passwordRevisionDate") ?? null,
      },
    };
  } finally {
    if (encryptedKey) {
      itemKey.fill(0);
    }
  }
}

async function encryptedLogin(input: CleanLoginInput, key: Uint8Array) {
  const uris = [];
  for (const entry of input.uris) {
    uris.push({
      uri: await encryptSymmetricString(entry.uri, key),
      match: entry.match ?? null,
      uriChecksum: await encryptSymmetricString(await sha256Base64(entry.uri), key),
    });
  }
  return {
    username: input.username ? await encryptSymmetricString(input.username, key) : null,
    password: input.password ? await encryptSymmetricString(input.password, key) : null,
    passwordRevisionDate: null,
    totp: input.totp ? await encryptSymmetricString(input.totp, key) : null,
    uris,
    autofillOnPageLoad: null,
    fido2Credentials: [],
  };
}

interface CleanLoginInput {
  name: string;
  username: string;
  password: string;
  totp?: string;
  uris: LoginWriteUri[];
  notes: string;
  favorite: boolean;
  folderId: string | null;
  fields: LoginWriteField[];
}

function validateLoginInput(input: LoginWriteInput): CleanLoginInput {
  const name = input.name.trim();
  const username = input.username.trim();
  const password = input.password;
  const totp = input.totp?.trim();
  const notes = (input.notes ?? "").trim();
  const uris = input.uris.map(normalizeLoginUri).filter((entry) => entry.uri);
  const fields = cleanWriteFields(input.fields);
  if (!name || name.length > 1_000) throw new Error("Enter a login name up to 1,000 characters.");
  if (username.length > 1_000) throw new Error("Username is too long.");
  if (password.length > 10_000) throw new Error("Password is too long.");
  if (totp && totp.length > 500) throw new Error("Authenticator key is too long.");
  if (notes.length > 10_000) throw new Error("Notes are too long.");
  return {
    name,
    username,
    password,
    ...(totp ? { totp } : {}),
    uris,
    notes,
    favorite: input.favorite === true,
    folderId: input.folderId ?? null,
    fields,
  };
}

function normalizeLoginUri(input: LoginWriteUri): LoginWriteUri {
  const trimmed = input.uri.trim();
  if (!trimmed) return { uri: "" };
  const candidate = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error("Enter a valid website URL.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Website URLs must use HTTPS or HTTP.");
  }
  return { uri: parsed.href, ...(input.match === undefined ? {} : { match: input.match }) };
}
