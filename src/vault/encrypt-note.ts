import { decryptSymmetricBytes, encryptSymmetricString } from "../crypto/bitwarden-crypto";
import {
  cleanWriteFields,
  encryptedFields,
  numberProperty,
  property,
  stringProperty,
  type WriteField,
} from "./cipher-payload";
import type { OrganizationKey } from "./models";

export type NoteWriteField = WriteField;

export interface NoteWriteInput {
  name: string;
  notes?: string;
  favorite?: boolean;
  folderId?: string | null;
  fields?: NoteWriteField[];
  organizationId?: string | null;
  collectionIds?: string[];
}

export async function createEncryptedNote(
  input: NoteWriteInput,
  userKey: Uint8Array,
  organization?: OrganizationKey,
): Promise<Record<string, unknown>> {
  const clean = validateNoteInput(input);
  const baseKey = organization ? organization.key : userKey;
  return {
    type: 2,
    folderId: clean.folderId,
    organizationId: organization?.organizationId ?? null,
    key: null,
    name: await encryptSymmetricString(clean.name, baseKey),
    notes: clean.notes ? await encryptSymmetricString(clean.notes, baseKey) : null,
    favorite: clean.favorite,
    reprompt: 0,
    fields: await encryptedFields(clean.fields, baseKey),
    passwordHistory: [],
    secureNote: { type: 0 },
  };
}

export async function updateEncryptedNote(
  rawCipher: Record<string, unknown>,
  input: NoteWriteInput,
  userKey: Uint8Array,
): Promise<Record<string, unknown>> {
  const clean = validateNoteInput(input);
  if (property(rawCipher, "OrganizationId", "organizationId")) {
    throw new Error("Editing organization-owned secure notes is not supported in this MVP.");
  }
  const encryptedKey = stringProperty(rawCipher, "Key", "key");
  const itemKey = encryptedKey ? await decryptSymmetricBytes(encryptedKey, userKey) : userKey;
  try {
    return {
      type: numberProperty(rawCipher, "Type", "type") ?? 2,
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
      secureNote: property(rawCipher, "SecureNote", "secureNote") ?? { type: 0 },
    };
  } finally {
    if (encryptedKey) {
      itemKey.fill(0);
    }
  }
}

interface CleanNoteInput {
  name: string;
  notes: string;
  favorite: boolean;
  folderId: string | null;
  fields: NoteWriteField[];
}

function validateNoteInput(input: NoteWriteInput): CleanNoteInput {
  const name = input.name.trim();
  const notes = (input.notes ?? "").trim();
  const fields = cleanWriteFields(input.fields);
  if (!name || name.length > 1_000) throw new Error("Enter a secure note name up to 1,000 characters.");
  if (notes.length > 10_000) throw new Error("Notes are too long.");
  return {
    name,
    notes,
    favorite: input.favorite === true,
    folderId: input.folderId ?? null,
    fields,
  };
}
