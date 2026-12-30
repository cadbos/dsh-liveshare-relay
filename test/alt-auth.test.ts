/**
 * Тесты альтернативного входа: контракт метода, `nostr` и реестр методов (§1.8, §1.9).
 *
 * Событие подписывается тем же `schnorr.sign` из `@noble/curves`, что и в браузерном
 * расширении NIP-07; тестовый ключ детерминированный — ни сеть, ни расширение для
 * проверки криптографии не нужны.
 */

import { describe, expect, it } from "vitest";
import { schnorr } from "@noble/curves/secp256k1.js";
import { ConfigError } from "../src/config/index.js";
import { AltAuthRegistry, buildAltAuthMethods } from "../src/auth/alt/registry.js";
import {
  computeNostrEventId,
  formatNostrExternalId,
  normalizeNostrExternalId,
  NOSTR_CLIENT_HINT,
  NOSTR_CREATED_AT_WINDOW_MS,
  NOSTR_EVENT_KIND,
  NOSTR_METHOD_ID,
  nostrAltAuthMethod,
  type NostrEventFields,
} from "../src/auth/alt/nostr.js";
import type { AltChallengeMessage, AltVerifyResult } from "../src/auth/alt/types.js";

/** Тестовый ключ подписи. */
const SECRET_KEY = new Uint8Array(32).fill(7);

/** Публичный ключ тестового ключа в hex — он же канонический `externalId`. */
const PUBKEY_HEX = Buffer.from(schnorr.getPublicKey(SECRET_KEY)).toString("hex");

/** Второй ключ: чужие подписи и проверка «ключ не совпал с ожидаемым». */
const OTHER_SECRET_KEY = new Uint8Array(32).fill(9);
const OTHER_PUBKEY_HEX = Buffer.from(schnorr.getPublicKey(OTHER_SECRET_KEY)).toString("hex");

const RELAY_URL = "https://relay.example.test";
const NONCE = "nonce-2f0f8f2d4a";
const ISSUED_AT = 1_800_000_000_000;

/** Момент выдачи challenge в секундах (поле `created_at` события). */
const ISSUED_AT_SECONDS = ISSUED_AT / 1000;

/** Сообщение challenge, которое подписывают тестовые события. */
function challengeMessage(overrides: Partial<AltChallengeMessage> = {}): AltChallengeMessage {
  return {
    nonce: NONCE,
    relayUrl: RELAY_URL,
    issuedAt: ISSUED_AT,
    expiresAt: ISSUED_AT + 300_000,
    ...overrides,
  };
}

/** Подписать событие NIP-42 указанным (по умолчанию тестовым) ключом. */
function signedEvent(
  overrides: Partial<NostrEventFields> = {},
  secretKey: Uint8Array = SECRET_KEY,
): NostrEventFields & { id: string; sig: string } {
  const fields: NostrEventFields = {
    kind: NOSTR_EVENT_KIND,
    content: "",
    tags: [
      ["relay", RELAY_URL],
      ["challenge", NONCE],
    ],
    created_at: ISSUED_AT_SECONDS,
    pubkey: PUBKEY_HEX,
    ...overrides,
  };
  const id = computeNostrEventId(fields);
  const sig = Buffer.from(schnorr.sign(Buffer.from(id, "hex"), secretKey)).toString("hex");
  return { ...fields, id, sig };
}

/** Проверить proof против сообщения через метод `nostr`. */
async function verify(
  proof: unknown,
  message: AltChallengeMessage = challengeMessage(),
  expectedExternalId?: string,
): Promise<AltVerifyResult> {
  return nostrAltAuthMethod.verify({
    message,
    proof,
    ...(expectedExternalId === undefined ? {} : { expectedExternalId }),
  });
}

/** Испортить последний символ hex-строки, оставив её формально валидной. */
function corruptLastHexDigit(hex: string): string {
  const last = hex.slice(-1);
  return `${hex.slice(0, -1)}${last === "0" ? "1" : "0"}`;
}

describe("nostr: verify", () => {
  it("принимает корректно подписанное событие NIP-42", async () => {
    const event = signedEvent();
    await expect(verify(event)).resolves.toEqual({ ok: true, externalId: PUBKEY_HEX });
  });

  it("пропускает посторонние теги и не требует их порядка", async () => {
    const event = signedEvent({
      tags: [
        ["client", "nos2x"],
        ["challenge", NONCE],
        ["relay", RELAY_URL],
      ],
    });
    await expect(verify(event)).resolves.toEqual({ ok: true, externalId: PUBKEY_HEX });
  });

  it("отклоняет подменённые поля события", async () => {
    const event = signedEvent();
    const patches: readonly [string, Record<string, unknown>][] = [
      ["pubkey", { pubkey: OTHER_PUBKEY_HEX }],
      ["sig", { sig: corruptLastHexDigit(event.sig) }],
      ["id", { id: "a".repeat(64) }],
      ["created_at", { created_at: event.created_at + 1 }],
      ["kind", { kind: NOSTR_EVENT_KIND + 1 }],
      ["content", { content: "x" }],
    ];
    for (const [name, patch] of patches) {
      await expect(verify({ ...event, ...patch }), name).resolves.toEqual({
        ok: false,
        reason: "proof-invalid",
      });
    }
  });

  it("отклоняет подпись чужим ключом", async () => {
    const event = signedEvent({}, OTHER_SECRET_KEY);
    await expect(verify(event)).resolves.toEqual({ ok: false, reason: "proof-invalid" });
  });

  it("отклоняет чужой relay и чужой challenge даже с валидной подписью", async () => {
    const wrongRelay = signedEvent({
      tags: [
        ["relay", "https://evil.example.test"],
        ["challenge", NONCE],
      ],
    });
    await expect(verify(wrongRelay)).resolves.toEqual({ ok: false, reason: "proof-invalid" });

    const wrongChallenge = signedEvent({
      tags: [
        ["relay", RELAY_URL],
        ["challenge", "another-nonce"],
      ],
    });
    await expect(verify(wrongChallenge)).resolves.toEqual({ ok: false, reason: "proof-invalid" });

    const message = challengeMessage({ relayUrl: "https://other-relay.example.test" });
    await expect(verify(signedEvent(), message)).resolves.toEqual({
      ok: false,
      reason: "proof-invalid",
    });
  });

  it("требует ровно один тег relay и ровно один тег challenge", async () => {
    const duplicateRelay = signedEvent({
      tags: [
        ["relay", RELAY_URL],
        ["relay", RELAY_URL],
        ["challenge", NONCE],
      ],
    });
    const duplicateChallenge = signedEvent({
      tags: [
        ["relay", RELAY_URL],
        ["challenge", NONCE],
        ["challenge", NONCE],
      ],
    });
    const missingRelay = signedEvent({ tags: [["challenge", NONCE]] });
    const missingChallenge = signedEvent({ tags: [["relay", RELAY_URL]] });
    const emptyChallenge = signedEvent({
      tags: [
        ["relay", RELAY_URL],
        ["challenge"],
      ],
    });
    const cases: readonly [string, unknown][] = [
      ["duplicate relay", duplicateRelay],
      ["duplicate challenge", duplicateChallenge],
      ["missing relay", missingRelay],
      ["missing challenge", missingChallenge],
      ["empty challenge", emptyChallenge],
    ];
    for (const [name, proof] of cases) {
      await expect(verify(proof), name).resolves.toEqual({ ok: false, reason: "proof-invalid" });
    }
  });

  it("держит окно created_at ±300 с от момента выдачи challenge", async () => {
    const windowSeconds = NOSTR_CREATED_AT_WINDOW_MS / 1000;

    const atLimit = signedEvent({ created_at: ISSUED_AT_SECONDS - windowSeconds });
    await expect(verify(atLimit)).resolves.toEqual({ ok: true, externalId: PUBKEY_HEX });

    const atFutureLimit = signedEvent({ created_at: ISSUED_AT_SECONDS + windowSeconds });
    await expect(verify(atFutureLimit)).resolves.toEqual({ ok: true, externalId: PUBKEY_HEX });

    const tooOld = signedEvent({ created_at: ISSUED_AT_SECONDS - windowSeconds - 1 });
    await expect(verify(tooOld)).resolves.toEqual({ ok: false, reason: "proof-invalid" });

    const tooNew = signedEvent({ created_at: ISSUED_AT_SECONDS + windowSeconds + 1 });
    await expect(verify(tooNew)).resolves.toEqual({ ok: false, reason: "proof-invalid" });
  });


  it("отклоняет мусор и огромные поля без исключений", async () => {
    const event = signedEvent();
    const garbage: readonly [string, unknown][] = [
      ["null", null],
      ["undefined", undefined],
      ["number", 42],
      ["string", "event"],
      ["array", [event]],
      ["empty object", {}],
      ["tags not array", { ...event, tags: "relay" }],
      ["tag entry not string", { ...event, tags: [[1, 2]] }],
      ["too many tags", { ...event, tags: Array.from({ length: 100 }, () => ["relay", RELAY_URL]) }],
      ["too long tag value", { ...event, tags: [["relay", "x".repeat(10_000)]] }],
      ["sig not hex", { ...event, sig: "zz".repeat(64) }],
      ["sig too short", { ...event, sig: event.sig.slice(0, 64) }],
      ["sig too long", { ...event, sig: `${event.sig}00` }],
      ["pubkey uppercase", { ...event, pubkey: event.pubkey.toUpperCase() }],
      ["id not hex", { ...event, id: null }],
      ["created_at float", { ...event, created_at: 1.5 }],
      ["created_at string", { ...event, created_at: String(ISSUED_AT_SECONDS) }],
      ["created_at zero", { ...event, created_at: 0 }],
      ["kind string", { ...event, kind: String(NOSTR_EVENT_KIND) }],
      ["content null", { ...event, content: null }],
    ];
    for (const [name, proof] of garbage) {
      await expect(verify(proof), name).resolves.toEqual({ ok: false, reason: "proof-invalid" });
    }
  });

  it("проверяет ожидаемый ключ при привязке (expectedExternalId)", async () => {
    const event = signedEvent();
    const npub = formatNostrExternalId(PUBKEY_HEX);
    await expect(verify(event, challengeMessage(), PUBKEY_HEX)).resolves.toEqual({
      ok: true,
      externalId: PUBKEY_HEX,
    });
    await expect(verify(event, challengeMessage(), npub)).resolves.toEqual({
      ok: true,
      externalId: PUBKEY_HEX,
    });
    await expect(verify(event, challengeMessage(), OTHER_PUBKEY_HEX)).resolves.toEqual({
      ok: false,
      reason: "proof-invalid",
    });
    await expect(verify(event, challengeMessage(), "not-a-key")).resolves.toEqual({
      ok: false,
      reason: "proof-invalid",
    });
    const foreign = signedEvent({}, OTHER_SECRET_KEY);
    await expect(verify(foreign, challengeMessage(), PUBKEY_HEX)).resolves.toEqual({
      ok: false,
      reason: "proof-invalid",
    });
  });

  it("сообщает id, название и подсказку для страниц входа", () => {
    expect(nostrAltAuthMethod.id).toBe(NOSTR_METHOD_ID);
    expect(nostrAltAuthMethod.id).toBe("nostr");
    expect(nostrAltAuthMethod.label).toBe("Nostr");
    expect(nostrAltAuthMethod.clientHint).toBe(NOSTR_CLIENT_HINT);
    expect(nostrAltAuthMethod.clientHint).toContain("NIP-07");
  });
});

describe("nostr: внешний ключ", () => {
  it("переводит npub1… ↔ hex в обе стороны", () => {
    const npub = formatNostrExternalId(PUBKEY_HEX);
    expect(npub.startsWith("npub1")).toBe(true);
    expect(normalizeNostrExternalId(npub)).toBe(PUBKEY_HEX);
    expect(formatNostrExternalId(PUBKEY_HEX.toUpperCase())).toBe(npub);
  });

  it("принимает hex в любом регистре и с пробелами по краям", () => {
    expect(normalizeNostrExternalId(PUBKEY_HEX.toUpperCase())).toBe(PUBKEY_HEX);
    expect(normalizeNostrExternalId(`  ${PUBKEY_HEX}\n`)).toBe(PUBKEY_HEX);
    expect(normalizeNostrExternalId(formatNostrExternalId(PUBKEY_HEX).toUpperCase())).toBe(
      PUBKEY_HEX,
    );
  });

  it("возвращает undefined на мусор", () => {
    const npub = formatNostrExternalId(PUBKEY_HEX);
    const brokenNpub = `${npub.slice(0, -1)}${npub.endsWith("q") ? "p" : "q"}`;
    const garbage = [
      "",
      "   ",
      "not-a-key",
      "npub1",
      "npub1qqqq",
      brokenNpub,
      PUBKEY_HEX.slice(0, 63),
      `${PUBKEY_HEX}0`,
      "z".repeat(64),
      "x".repeat(10_000),
    ];
    for (const raw of garbage) {
      expect(normalizeNostrExternalId(raw), raw).toBeUndefined();
    }
  });

  it("не подменяет невалидный ключ в formatExternalId", () => {
    expect(formatNostrExternalId("not-a-key")).toBe("not-a-key");
    expect(formatNostrExternalId("")).toBe("");
  });
});


describe("AltAuthRegistry", () => {
  it("собирает методы, известные сборке", () => {
    const methods = buildAltAuthMethods();
    expect(methods.map((method) => method.id)).toEqual(["nostr"]);
    expect(methods[0]).toBe(nostrAltAuthMethod);
  });

  it("отдаёт включённые методы и скрывает выключенные", () => {
    const registry = new AltAuthRegistry(buildAltAuthMethods(), ["nostr"]);
    expect(registry.known("nostr")).toBe(true);
    expect(registry.has("nostr")).toBe(true);
    expect(registry.get("nostr")).toBe(nostrAltAuthMethod);
    expect(registry.list().map((method) => method.id)).toEqual(["nostr"]);
    expect(registry.ids()).toEqual(["nostr"]);
    expect(registry.knownIds()).toEqual(["nostr"]);
  });

  it("при пустом RELAY_AUTH_METHODS метод известен, но выключен", () => {
    const registry = new AltAuthRegistry(buildAltAuthMethods(), []);
    expect(registry.known("nostr")).toBe(true);
    expect(registry.has("nostr")).toBe(false);
    expect(registry.get("nostr")).toBeUndefined();
    expect(registry.list()).toEqual([]);
    expect(registry.ids()).toEqual([]);
  });

  it("не находит метод, которого нет в сборке (fail-closed)", () => {
    const registry = new AltAuthRegistry(buildAltAuthMethods(), ["nostr"]);
    expect(registry.known("webauthn")).toBe(false);
    expect(registry.has("webauthn")).toBe(false);
    expect(registry.get("webauthn")).toBeUndefined();
  });

  it("падает с ConfigError на неизвестный id в RELAY_AUTH_METHODS", () => {
    expect(() => new AltAuthRegistry(buildAltAuthMethods(), ["webauthn"])).toThrow(ConfigError);
    try {
      new AltAuthRegistry(buildAltAuthMethods(), ["webauthn"]);
      expect.unreachable("ConfigError ожидалась");
    } catch (error) {
      expect(error).toBeInstanceOf(ConfigError);
      const message = (error as Error).message;
      expect(message).toContain("webauthn");
      expect(message).toContain("nostr");
    }
  });

  it("подключает новый метод без правок реестра", () => {
    const fake = {
      ...nostrAltAuthMethod,
      id: "fake",
      label: "Fake",
      async verify(): Promise<AltVerifyResult> {
        return { ok: false, reason: "proof-invalid" };
      },
    };
    const registry = new AltAuthRegistry([...buildAltAuthMethods(), fake], ["fake"]);
    expect(registry.known("nostr")).toBe(true);
    expect(registry.has("nostr")).toBe(false);
    expect(registry.ids()).toEqual(["fake"]);
    expect(registry.get("fake")?.label).toBe("Fake");
  });
});

