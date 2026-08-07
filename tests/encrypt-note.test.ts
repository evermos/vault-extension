import { describe, expect, it } from "vitest";

import { decryptSymmetricBytes, decryptSymmetricString, encryptSymmetricBytes } from "../src/crypto/bitwarden-crypto";
import { createEncryptedNote, updateEncryptedNote } from "../src/vault/encrypt-note";
import { decryptVault } from "../src/vault/decrypt-vault";

describe("encrypted secure note writes", () => {
  it("creates a personal secure note encrypted directly with the account key", async () => {
    const userKey = crypto.getRandomValues(new Uint8Array(64));
    const payload = await createEncryptedNote(
      { name: "Wifi password", notes: "SSID: home\nPassword: hunter2", favorite: true },
      userKey,
    );

    expect(payload.type).toBe(2);
    expect(payload.key).toBeNull();
    expect(payload.secureNote).toEqual({ type: 0 });
    await expect(decryptSymmetricString(payload.name as string, userKey)).resolves.toBe("Wifi password");
    await expect(decryptSymmetricString(payload.notes as string, userKey)).resolves.toBe(
      "SSID: home\nPassword: hunter2",
    );
  });

  it("round-trips through decryptVault as a note-type item, matching the real Vaultwarden response shape (no Key field)", async () => {
    const userKey = crypto.getRandomValues(new Uint8Array(64));
    const payload = await createEncryptedNote({ name: "Recovery codes", notes: "1234-5678" }, userKey);
    const sync = {
      Profile: { Email: "test@example.com", Organizations: [] },
      Ciphers: [{ ...payload, Id: "note-1", RevisionDate: "2026-08-01T00:00:00Z" }],
      Folders: [],
      Collections: [],
    };

    const result = await decryptVault(sync, userKey);

    expect(result.failures).toBe(0);
    expect(result.items).toEqual([
      {
        id: "note-1",
        type: "note",
        name: "Recovery codes",
        username: "",
        password: "",
        notes: "1234-5678",
        favorite: false,
        reprompt: false,
        fields: [],
        collectionIds: [],
        uris: [],
      },
    ]);
  });

  it("preserves an existing per-item key when updating a keyed secure note", async () => {
    const userKey = crypto.getRandomValues(new Uint8Array(64));
    const itemKey = crypto.getRandomValues(new Uint8Array(64));
    const raw = { Key: await encryptSymmetricBytes(itemKey, userKey), Type: 2 };
    const updated = await updateEncryptedNote(raw, { name: "Renamed", notes: "updated" }, userKey);

    expect(updated.key).toBe(raw.Key);
    await expect(decryptSymmetricString(updated.name as string, itemKey)).resolves.toBe("Renamed");
    await expect(decryptSymmetricBytes(updated.key as string, userKey)).resolves.toBeInstanceOf(Uint8Array);
  });

  it("refuses organization-owned secure note updates", async () => {
    const userKey = crypto.getRandomValues(new Uint8Array(64));
    await expect(
      updateEncryptedNote({ organizationId: "org" }, { name: "No", notes: "" }, userKey),
    ).rejects.toThrow(/organization-owned/);
  });
});
