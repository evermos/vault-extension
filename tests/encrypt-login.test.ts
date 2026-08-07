import { describe, expect, it } from "vitest";

import { decryptSymmetricString, sha256Base64 } from "../src/crypto/bitwarden-crypto";
import { createEncryptedLogin, updateEncryptedLogin } from "../src/vault/encrypt-login";

describe("encrypted login writes", () => {
  it("creates a personal cipher encrypted directly with the account key, with a verifiable URI checksum", async () => {
    const userKey = crypto.getRandomValues(new Uint8Array(64));
    const payload = await createEncryptedLogin(
      {
        name: "Example",
        username: "person@example.com",
        password: "secret",
        uris: [{ uri: "https://example.com/login" }],
        notes: "personal",
        favorite: true,
      },
      userKey,
    );
    const login = payload.login as Record<string, unknown>;
    const uri = (login.uris as Array<Record<string, string>>)[0]!;

    expect(payload.key).toBeNull();
    await expect(decryptSymmetricString(payload.name as string, userKey)).resolves.toBe("Example");
    await expect(decryptSymmetricString(login.username as string, userKey)).resolves.toBe("person@example.com");
    await expect(decryptSymmetricString(login.password as string, userKey)).resolves.toBe("secret");
    await expect(decryptSymmetricString(uri.uri!, userKey)).resolves.toBe("https://example.com/login");
    await expect(decryptSymmetricString(uri.uriChecksum!, userKey)).resolves.toBe(
      await sha256Base64("https://example.com/login"),
    );
    expect(payload.organizationId).toBeNull();
  });

  it("preserves protected login metadata while updating editable fields", async () => {
    const userKey = crypto.getRandomValues(new Uint8Array(64));
    const original = await createEncryptedLogin(
      { name: "Old", username: "old", password: "old-pass", uris: [{ uri: "https://old.example" }] },
      userKey,
    );
    const raw = { ...original, Id: "cipher-id", RevisionDate: "2026-08-01T00:00:00Z" };
    const updated = await updateEncryptedLogin(
      raw,
      {
        name: "New",
        username: "new",
        password: "new-pass",
        totp: "otpauth://totp/test?secret=ABC",
        uris: [{ uri: "https://new.example" }],
      },
      userKey,
    );
    const login = updated.login as Record<string, unknown>;

    await expect(decryptSymmetricString(login.totp as string, userKey)).resolves.toBe(
      "otpauth://totp/test?secret=ABC",
    );
    expect(updated.lastKnownRevisionDate).toBe("2026-08-01T00:00:00Z");
    await expect(decryptSymmetricString(updated.name as string, userKey)).resolves.toBe("New");
    await expect(decryptSymmetricString(login.password as string, userKey)).resolves.toBe("new-pass");
  });

  it("continues honoring an existing per-item key when updating a cipher that already has one", async () => {
    const userKey = crypto.getRandomValues(new Uint8Array(64));
    const itemKey = crypto.getRandomValues(new Uint8Array(64));
    const { encryptSymmetricBytes } = await import("../src/crypto/bitwarden-crypto");
    const raw = {
      Key: await encryptSymmetricBytes(itemKey, userKey),
      Login: {},
    };
    const updated = await updateEncryptedLogin(
      raw,
      { name: "Keyed", username: "", password: "", uris: [] },
      userKey,
    );

    expect(updated.key).toBe(raw.Key);
    await expect(decryptSymmetricString(updated.name as string, itemKey)).resolves.toBe("Keyed");
  });

  it("encrypts a collection-owned login directly with the organization key", async () => {
    const userKey = crypto.getRandomValues(new Uint8Array(64));
    const orgKey = crypto.getRandomValues(new Uint8Array(64));
    const payload = await createEncryptedLogin(
      { name: "Shared", username: "team", password: "team-pass", uris: [] },
      userKey,
      { organizationId: "org-1", key: orgKey },
    );

    expect(payload.organizationId).toBe("org-1");
    expect(payload.key).toBeNull();
    await expect(decryptSymmetricString(payload.name as string, orgKey)).resolves.toBe("Shared");
    await expect(decryptSymmetricString(payload.name as string, userKey)).rejects.toThrow();
  });

  it("refuses organization-owned cipher updates", async () => {
    const userKey = crypto.getRandomValues(new Uint8Array(64));
    await expect(
      updateEncryptedLogin(
        { organizationId: "org" },
        { name: "No", username: "", password: "", uris: [] },
        userKey,
      ),
    ).rejects.toThrow(/organization-owned/);
  });
});
