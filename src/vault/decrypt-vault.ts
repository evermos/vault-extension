import type { SyncResponse } from "../api/models";
import {
  decryptRsaKey,
  decryptSymmetricBytes,
  decryptSymmetricString,
  sha256Base64,
} from "../crypto/bitwarden-crypto";
import type {
  VaultCollection,
  VaultField,
  VaultFolder,
  VaultItem,
  VaultItemDetail,
  VaultItemSummary,
  VaultOrganization,
  VaultUri,
} from "./models";

export interface VaultDecryptionResult {
  items: VaultItem[];
  failures: number;
  folders: VaultFolder[];
  organizations: VaultOrganization[];
  collections: VaultCollection[];
  organizationKeys: Map<string, Uint8Array>;
}

export type VaultScope =
  | { kind: "all" }
  | { kind: "private" }
  | { kind: "folder"; folderId: string | null }
  | { kind: "organization"; organizationId: string }
  | { kind: "collection"; collectionId: string };

export async function decryptVault(
  sync: SyncResponse,
  userKey: Uint8Array,
  identityPrivateKey?: string,
): Promise<VaultDecryptionResult> {
  if (userKey.length !== 64) {
    throw new Error("The decrypted account key has an invalid length.");
  }
  const profile = record(sync.Profile ?? sync.profile);
  const orgKeys = await decryptOrganizationKeys(profile, userKey, identityPrivateKey);
  const ciphers = sync.Ciphers ?? sync.ciphers;
  const rawCiphers = Array.isArray(ciphers) ? ciphers : [];
  const items: VaultItem[] = [];
  let failures = 0;

  for (const raw of rawCiphers) {
    try {
      const cipher = record(raw);
      const cipherType = cipher ? number(cipher, "Type", "type") : undefined;
      if (
        !cipher ||
        (cipherType !== 1 && cipherType !== 2) ||
        value(cipher, "DeletedDate", "deletedDate")
      ) {
        continue;
      }
      const organizationId = string(cipher, "OrganizationId", "organizationId");
      const baseKey = organizationId ? orgKeys.get(organizationId) : userKey;
      if (!baseKey) {
        failures += 1;
        continue;
      }
      items.push(
        cipherType === 1
          ? await decryptLoginCipher(cipher, baseKey, organizationId)
          : await decryptNoteCipher(cipher, baseKey, organizationId),
      );
    } catch {
      failures += 1;
    }
  }

  items.sort((left, right) => {
    if (left.favorite !== right.favorite) {
      return left.favorite ? -1 : 1;
    }
    return left.name.localeCompare(right.name, undefined, { sensitivity: "base" });
  });

  const folders = await decryptFolders(sync, userKey);
  const organizations = decryptOrganizations(profile);
  const collections = await decryptCollections(sync, orgKeys);

  return { items, failures, folders, organizations, collections, organizationKeys: orgKeys };
}

export function matchesVaultScope(item: VaultItem, scope: VaultScope): boolean {
  switch (scope.kind) {
    case "all":
      return true;
    case "private":
      return item.organizationId === undefined;
    case "folder":
      return scope.folderId === null ? item.folderId === undefined : item.folderId === scope.folderId;
    case "organization":
      return item.organizationId === scope.organizationId;
    case "collection":
      return item.collectionIds.includes(scope.collectionId);
  }
}

async function decryptFolders(sync: SyncResponse, userKey: Uint8Array): Promise<VaultFolder[]> {
  const raw = sync.Folders ?? sync.folders;
  const rawFolders = Array.isArray(raw) ? raw : [];
  const folders: VaultFolder[] = [];
  for (const entry of rawFolders) {
    try {
      const folder = record(entry);
      if (!folder) continue;
      const id = requiredString(folder, "Id", "id");
      const name = await decryptRequiredString(folder, userKey, "Name", "name");
      folders.push({ id, name });
    } catch {
      // A damaged folder name does not make the rest of the vault unusable.
    }
  }
  return folders.sort((left, right) => left.name.localeCompare(right.name, undefined, { sensitivity: "base" }));
}

function decryptOrganizations(profile: Record<string, unknown> | undefined): VaultOrganization[] {
  if (!profile) return [];
  const organizationsNew = value(profile, "OrganizationsNew", "organizationsNew");
  const organizationsLegacy = value(profile, "Organizations", "organizations");
  const organizationsValue = Array.isArray(organizationsNew) && organizationsNew.length > 0
    ? organizationsNew
    : organizationsLegacy;
  if (!Array.isArray(organizationsValue)) return [];
  const organizations: VaultOrganization[] = [];
  for (const raw of organizationsValue) {
    const organization = record(raw);
    if (!organization) continue;
    const id = string(organization, "Id", "id");
    const name = string(organization, "Name", "name");
    if (id && name) organizations.push({ id, name });
  }
  return organizations.sort((left, right) => left.name.localeCompare(right.name, undefined, { sensitivity: "base" }));
}

async function decryptCollections(
  sync: SyncResponse,
  orgKeys: Map<string, Uint8Array>,
): Promise<VaultCollection[]> {
  const raw = sync.Collections ?? sync.collections;
  const rawCollections = Array.isArray(raw) ? raw : [];
  const collections: VaultCollection[] = [];
  for (const entry of rawCollections) {
    try {
      const collection = record(entry);
      if (!collection) continue;
      const id = requiredString(collection, "Id", "id");
      const organizationId = requiredString(collection, "OrganizationId", "organizationId");
      const key = orgKeys.get(organizationId);
      if (!key) continue;
      const name = await decryptRequiredString(collection, key, "Name", "name");
      collections.push({ id, name, organizationId });
    } catch {
      // A damaged collection name does not make the rest of the vault unusable.
    }
  }
  return collections.sort((left, right) => left.name.localeCompare(right.name, undefined, { sensitivity: "base" }));
}

export function listVaultItems(
  items: VaultItem[],
  queryInput: string,
  currentUrl?: string,
  scope: VaultScope = { kind: "all" },
): VaultItemSummary[] {
  const query = queryInput.trim().toLocaleLowerCase();
  return items
    .filter((item) => matchesVaultScope(item, scope))
    .map((item) => ({ item, matched: currentUrl ? matchesCurrentUrl(item, currentUrl) : false }))
    .filter(({ item, matched }) => {
      if (!query) {
        return true;
      }
      return (
        matched ||
        item.name.toLocaleLowerCase().includes(query) ||
        item.username.toLocaleLowerCase().includes(query) ||
        (item.notes?.toLocaleLowerCase().includes(query) ?? false) ||
        item.uris.some((uri) => uri.uri.toLocaleLowerCase().includes(query))
      );
    })
    .sort((left, right) => Number(right.matched) - Number(left.matched))
    .map(({ item, matched }) => ({
      id: item.id,
      type: item.type,
      name: item.name,
      username: item.username,
      favorite: item.favorite,
      requiresReprompt: item.reprompt,
      editable: item.organizationId === undefined,
      matched,
      collectionIds: item.collectionIds,
      ...(item.folderId === undefined ? {} : { folderId: item.folderId }),
      ...(item.organizationId === undefined ? {} : { organizationId: item.organizationId }),
      ...(item.uris[0] ? { uri: item.uris[0].uri } : {}),
    }));
}

export function getVaultItemDetail(
  item: VaultItem,
  currentUrl?: string,
  repromptSatisfied = false,
): VaultItemDetail {
  const protectedItem = item.reprompt && !repromptSatisfied;
  return {
    id: item.id,
    type: item.type,
    name: item.name,
    username: item.username,
    password: protectedItem ? "" : item.password,
    hasTotp: !protectedItem && Boolean(item.totp),
    protected: protectedItem,
    favorite: item.favorite,
    requiresReprompt: item.reprompt,
    matched: currentUrl ? matchesCurrentUrl(item, currentUrl) : false,
    uris: item.uris,
    fields: protectedItem ? [] : item.fields,
    editable: item.organizationId === undefined,
    collectionIds: item.collectionIds,
    ...(item.folderId === undefined ? {} : { folderId: item.folderId }),
    ...(item.organizationId === undefined ? {} : { organizationId: item.organizationId }),
    ...(item.uris[0] ? { uri: item.uris[0].uri } : {}),
    ...(protectedItem || item.totp === undefined ? {} : { totp: item.totp }),
    ...(protectedItem || item.notes === undefined ? {} : { notes: item.notes }),
  };
}

export function matchesCurrentUrl(item: VaultItem, currentUrl: string): boolean {
  const page = safeUrl(currentUrl);
  if (!page || (page.protocol !== "http:" && page.protocol !== "https:")) {
    return false;
  }
  return item.uris.some(({ uri, match }) => {
    // Bitwarden URI match strategies: Domain (0/default), Host (1),
    // Starts With (2), Exact (3), Regular Expression (4), and Never (5).
    // Unknown strategies fail closed so a future server value cannot broaden access.
    if (match === 5) {
      return false;
    }
    if (match === 4) {
      try {
        return new RegExp(uri, "i").test(page.href);
      } catch {
        return false;
      }
    }
    const saved = safeUrl(uri);
    if (!saved) {
      return false;
    }
    if (match === 3) {
      return page.href === saved.href;
    }
    if (match === 2) {
      return page.href.startsWith(saved.href);
    }
    if (match === 1) {
      return page.hostname === saved.hostname && page.port === saved.port;
    }
    if (match !== undefined && match !== 0) {
      return false;
    }
    const pageHost = page.hostname.toLocaleLowerCase();
    const savedHost = saved.hostname.toLocaleLowerCase();
    return pageHost === savedHost || pageHost.endsWith(`.${savedHost}`);
  });
}

async function decryptLoginCipher(
  cipher: Record<string, unknown>,
  baseKey: Uint8Array,
  organizationId?: string,
): Promise<VaultItem> {
  const encryptedItemKey = string(cipher, "Key", "key");
  const itemKey = encryptedItemKey
    ? await decryptSymmetricBytes(encryptedItemKey, baseKey)
    : baseKey;
  try {
    if (itemKey.length !== 64) {
      throw new Error("A cipher key has an invalid length.");
    }
    const login = record(value(cipher, "Login", "login"));
    if (!login) {
      throw new Error("Login cipher is missing its login payload.");
    }
    const id = requiredString(cipher, "Id", "id");
    const name = await decryptRequiredString(cipher, itemKey, "Name", "name");
    const username = await decryptOptionalString(login, itemKey, "Username", "username");
    const canViewPassword = value(cipher, "ViewPassword", "viewPassword") !== false;
    const password = canViewPassword
      ? await decryptOptionalString(login, itemKey, "Password", "password")
      : undefined;
    const totp = canViewPassword
      ? await decryptOptionalString(login, itemKey, "Totp", "totp")
      : undefined;
    const notes = await decryptOptionalString(cipher, itemKey, "Notes", "notes");
    const uris = await decryptUris(login, itemKey, Boolean(encryptedItemKey));
    const fields = await decryptFields(cipher, itemKey);
    const folderId = string(cipher, "FolderId", "folderId");
    const collectionIds = stringArray(cipher, "CollectionIds", "collectionIds");

    return {
      id,
      type: "login",
      name,
      username: username ?? "",
      password: password ?? "",
      favorite: boolean(cipher, "Favorite", "favorite"),
      reprompt: number(cipher, "Reprompt", "reprompt") === 1,
      uris,
      fields,
      collectionIds,
      ...(organizationId === undefined ? {} : { organizationId }),
      ...(folderId === undefined ? {} : { folderId }),
      ...(totp === undefined ? {} : { totp }),
      ...(notes === undefined ? {} : { notes }),
    };
  } finally {
    if (encryptedItemKey) {
      itemKey.fill(0);
    }
  }
}

async function decryptNoteCipher(
  cipher: Record<string, unknown>,
  baseKey: Uint8Array,
  organizationId?: string,
): Promise<VaultItem> {
  const encryptedItemKey = string(cipher, "Key", "key");
  const itemKey = encryptedItemKey
    ? await decryptSymmetricBytes(encryptedItemKey, baseKey)
    : baseKey;
  try {
    if (itemKey.length !== 64) {
      throw new Error("A cipher key has an invalid length.");
    }
    const id = requiredString(cipher, "Id", "id");
    const name = await decryptRequiredString(cipher, itemKey, "Name", "name");
    const notes = await decryptOptionalString(cipher, itemKey, "Notes", "notes");
    const fields = await decryptFields(cipher, itemKey);
    const folderId = string(cipher, "FolderId", "folderId");
    const collectionIds = stringArray(cipher, "CollectionIds", "collectionIds");

    return {
      id,
      type: "note",
      name,
      username: "",
      password: "",
      favorite: boolean(cipher, "Favorite", "favorite"),
      reprompt: number(cipher, "Reprompt", "reprompt") === 1,
      uris: [],
      fields,
      collectionIds,
      ...(organizationId === undefined ? {} : { organizationId }),
      ...(folderId === undefined ? {} : { folderId }),
      ...(notes === undefined ? {} : { notes }),
    };
  } finally {
    if (encryptedItemKey) {
      itemKey.fill(0);
    }
  }
}

async function decryptFields(cipher: Record<string, unknown>, key: Uint8Array): Promise<VaultField[]> {
  const rawFields = value(cipher, "Fields", "fields");
  if (!Array.isArray(rawFields)) {
    return [];
  }
  const fields: VaultField[] = [];
  for (const raw of rawFields) {
    try {
      const entry = record(raw);
      if (!entry) continue;
      const fieldType = number(entry, "Type", "type") ?? 0;
      if (fieldType !== 0 && fieldType !== 1) {
        continue;
      }
      const name = await decryptOptionalString(entry, key, "Name", "name");
      const fieldValue = await decryptOptionalString(entry, key, "Value", "value");
      fields.push({ name: name ?? "", value: fieldValue ?? "", hidden: fieldType === 1 });
    } catch {
      // A damaged custom field does not make the rest of the item unusable.
    }
  }
  return fields;
}

async function decryptUris(
  login: Record<string, unknown>,
  key: Uint8Array,
  requiresChecksum: boolean,
): Promise<VaultUri[]> {
  const rawUris = value(login, "Uris", "uris");
  if (!Array.isArray(rawUris)) {
    return [];
  }
  const uris: VaultUri[] = [];
  for (const raw of rawUris) {
    try {
      const entry = record(raw);
      if (!entry) {
        continue;
      }
      const encryptedUri = string(entry, "Uri", "uri");
      if (!encryptedUri) {
        continue;
      }
      const uri = await decryptSymmetricString(encryptedUri, key);
      if (requiresChecksum) {
        const encryptedChecksum = string(entry, "UriChecksum", "uriChecksum");
        if (!encryptedChecksum) {
          continue;
        }
        const expected = await decryptSymmetricString(encryptedChecksum, key);
        const actual = await sha256Base64(uri);
        if (expected !== actual) {
          continue;
        }
      }
      const match = number(entry, "Match", "match");
      uris.push({ uri, ...(match === undefined ? {} : { match }) });
    } catch {
      // A damaged URI does not make the rest of a login unusable.
    }
  }
  return uris;
}

async function decryptOrganizationKeys(
  profile: Record<string, unknown> | undefined,
  userKey: Uint8Array,
  identityPrivateKey?: string,
): Promise<Map<string, Uint8Array>> {
  const result = new Map<string, Uint8Array>();
  if (!profile) {
    return result;
  }
  const encryptedPrivateKey = string(profile, "PrivateKey", "privateKey") ?? identityPrivateKey;
  if (!encryptedPrivateKey) {
    return result;
  }
  let privateKey: Uint8Array;
  try {
    privateKey = await decryptSymmetricBytes(encryptedPrivateKey, userKey);
  } catch {
    return result;
  }
  const organizationsNew = value(profile, "OrganizationsNew", "organizationsNew");
  const organizationsLegacy = value(profile, "Organizations", "organizations");
  const organizationsValue = Array.isArray(organizationsNew) && organizationsNew.length > 0
    ? organizationsNew
    : organizationsLegacy;
  if (!Array.isArray(organizationsValue)) {
    privateKey.fill(0);
    return result;
  }
  for (const raw of organizationsValue) {
    try {
      const organization = record(raw);
      if (!organization) {
        continue;
      }
      const id = requiredString(organization, "Id", "id");
      const encryptedKey = requiredString(organization, "Key", "key");
      const key = await decryptRsaKey(encryptedKey, privateKey);
      if (key.length === 64) {
        result.set(id, key);
      }
    } catch {
      // Unsupported organization keys are isolated to that organization.
    }
  }
  privateKey.fill(0);
  return result;
}

async function decryptRequiredString(
  source: Record<string, unknown>,
  key: Uint8Array,
  pascal: string,
  camel: string,
): Promise<string> {
  const encrypted = requiredString(source, pascal, camel);
  return decryptSymmetricString(encrypted, key);
}

async function decryptOptionalString(
  source: Record<string, unknown>,
  key: Uint8Array,
  pascal: string,
  camel: string,
): Promise<string | undefined> {
  const encrypted = string(source, pascal, camel);
  return encrypted ? decryptSymmetricString(encrypted, key) : undefined;
}

function safeUrl(input: string): URL | null {
  const trimmed = input.trim();
  if (!trimmed) {
    return null;
  }
  try {
    return new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
  } catch {
    return null;
  }
}

function record(input: unknown): Record<string, unknown> | undefined {
  return typeof input === "object" && input !== null && !Array.isArray(input)
    ? (input as Record<string, unknown>)
    : undefined;
}

function value(source: Record<string, unknown>, pascal: string, camel: string): unknown {
  return source[pascal] ?? source[camel];
}

function string(source: Record<string, unknown>, pascal: string, camel: string): string | undefined {
  const result = value(source, pascal, camel);
  return typeof result === "string" ? result : undefined;
}

function requiredString(source: Record<string, unknown>, pascal: string, camel: string): string {
  const result = string(source, pascal, camel);
  if (!result) {
    throw new Error(`Vault data is missing ${pascal}.`);
  }
  return result;
}

function number(source: Record<string, unknown>, pascal: string, camel: string): number | undefined {
  const result = value(source, pascal, camel);
  return typeof result === "number" ? result : undefined;
}

function boolean(source: Record<string, unknown>, pascal: string, camel: string): boolean {
  return value(source, pascal, camel) === true;
}

function stringArray(source: Record<string, unknown>, pascal: string, camel: string): string[] {
  const result = value(source, pascal, camel);
  return Array.isArray(result) ? result.filter((entry): entry is string => typeof entry === "string") : [];
}
