/**
 * Тесты альтернативного входа: контракт метода, `nostr` и реестр методов (§1.8, §1.9).
 *
 * Событие подписывается тем же `schnorr.sign` из `@noble/curves`, что и в браузерном
 * расширении NIP-07; тестовый ключ детерминированный — ни сеть, ни расширение для
 * проверки криптографии не нужны.
 */

import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { schnorr } from "@noble/curves/secp256k1.js";
import { ConfigError, loadConfig } from "../src/config/index.js";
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
import { ALT_AUTH_ERRORS, CHALLENGE_RATE_LIMIT_MAX } from "../src/auth/alt/routes.js";
import { renderAltAuthBlock, renderAltAuthScript } from "../src/auth/alt/client.js";
import { hashPassword } from "../src/auth/users.js";
import { hashToken } from "../src/store/index.js";
import { createRelay, type Relay } from "../src/main.js";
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


// --- HTTP-поток challenge–verify (§1.9) ---------------------------------------

/** Запущенный релей с включённым `nostr` и тремя аккаунтами из `users.yaml`. */
interface RunningRelay {
  readonly relay: Relay;
  readonly baseUrl: string;
  readonly dir: string;
}

/**
 * Поднять релей для HTTP-сценариев альтернативного входа.
 * @param extraEnv - дополнительные переменные окружения (переопределяют базу).
 * @returns релей, базовый URL и временный каталог.
 */
async function startRelay(extraEnv: NodeJS.ProcessEnv = {}): Promise<RunningRelay> {
  const dir = mkdtempSync(join(tmpdir(), "relay-alt-"));
  const usersFile = join(dir, "users.yaml");
  const hash = await hashPassword("owner-password-123");
  writeFileSync(
    usersFile,
    `users:
  owner1:
    subjectId: owner1
    displayName: Owner
    password: ${hash}
    roles:
      - owner
  viewer1:
    subjectId: viewer1
    displayName: Viewer
    password: ${hash}
    roles:
      - viewer
  banned1:
    subjectId: banned1
    displayName: Banned
    password: ${hash}
    roles:
      - banned
`,
    "utf8",
  );
  const env: NodeJS.ProcessEnv = {
    RELAY_SIGNING_SECRET: randomBytes(32).toString("base64url"),
    RELAY_USERS_FILE: usersFile,
    RELAY_DATABASE_PATH: join(dir, "relay.db"),
    RELAY_PORT: String(20_000 + Math.floor(Math.random() * 20_000)),
    RELAY_HOST: "127.0.0.1",
    RELAY_PUBLIC_URL: "https://relay.example.test",
    RELAY_AUTH_METHODS: "nostr",
  };
  Object.assign(env, extraEnv);
  const relay = createRelay(loadConfig(env));
  const { port } = await relay.listen();
  return { relay, baseUrl: `http://127.0.0.1:${String(port)}`, dir };
}

/** Ответ JSON-эндпоинта ALT-входа. */
interface AltHttpResponse {
  readonly status: number;
  readonly json: Record<string, unknown>;
  readonly setCookie: string;
}

/**
 * Отправить JSON на `POST /__liveshare/auth/<method>/<action>`.
 * @param baseUrl - базовый URL релея.
 * @param method - id метода (`nostr`).
 * @param action - `challenge` или `verify`.
 * @param body - тело запроса.
 * @param cookie - заголовок Cookie (пусто — без cookie).
 * @returns статус, разобранный JSON и `set-cookie`.
 */
async function postAlt(
  baseUrl: string,
  method: string,
  action: "challenge" | "verify",
  body: unknown,
  cookie = "",
): Promise<AltHttpResponse> {
  const response = await fetch(`${baseUrl}/__liveshare/auth/${method}/${action}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(cookie === "" ? {} : { cookie }),
    },
    body: JSON.stringify(body),
    redirect: "manual",
  });
  const text = await response.text();
  let json: Record<string, unknown> = {};
  try {
    if (text !== "") json = JSON.parse(text) as Record<string, unknown>;
  } catch {
    json = {};
  }
  return {
    status: response.status,
    json,
    setCookie: response.headers.get("set-cookie") ?? "",
  };
}

/**
 * Значение cookie из заголовка `set-cookie`.
 * @param setCookie - заголовок целиком (`name=value; Path=…`).
 * @param name - имя cookie.
 * @returns декодированное значение или пустая строка.
 */
function cookieValue(setCookie: string, name: string): string {
  for (const part of setCookie.split(";")) {
    const trimmed = part.trim();
    if (!trimmed.startsWith(`${name}=`)) continue;
    return decodeURIComponent(trimmed.slice(name.length + 1));
  }
  return "";
}


/** Выданный challenge вместе с cookie nonce для verify. */
interface IssuedHttpChallenge {
  readonly challengeId: string;
  readonly nonce: string;
  readonly relayUrl: string;
  readonly nonceCookie: string;
  readonly response: AltHttpResponse;
}

/**
 * Запросить challenge и собрать из ответа всё нужное для verify.
 * @param baseUrl - базовый URL релея.
 * @param body - тело запроса (`purpose` и параметры назначения).
 * @param cookie - Cookie сессии (для `link`).
 * @returns параметры challenge и сырой ответ.
 */
async function beginChallenge(
  baseUrl: string,
  body: Record<string, unknown>,
  cookie = "",
): Promise<IssuedHttpChallenge> {
  const response = await postAlt(baseUrl, "nostr", "challenge", body, cookie);
  const nonce = typeof response.json["nonce"] === "string" ? response.json["nonce"] : "";
  return {
    challengeId:
      typeof response.json["challengeId"] === "string" ? response.json["challengeId"] : "",
    nonce,
    relayUrl: typeof response.json["relay"] === "string" ? response.json["relay"] : "",
    nonceCookie: `relay_auth_nonce=${encodeURIComponent(nonce)}`,
    response,
  };
}

/**
 * Подписать challenge NIP-42-событием с текущим временем.
 * @param challenge - параметры challenge.
 * @param secretKey - ключ подписи (по умолчанию тестовый).
 * @returns подписанное событие.
 */
function signCurrent(
  challenge: IssuedHttpChallenge,
  secretKey: Uint8Array = SECRET_KEY,
): ReturnType<typeof signedEvent> {
  return signedEvent(
    {
      // Публичный ключ — из того же ключа, которым подписываем: иначе подпись
      // не сойдётся с `pubkey` события.
      pubkey: Buffer.from(schnorr.getPublicKey(secretKey)).toString("hex"),
      tags: [
        ["relay", challenge.relayUrl],
        ["challenge", challenge.nonce],
      ],
      created_at: Math.floor(Date.now() / 1000),
    },
    secretKey,
  );
}

/** Ключ по номеру: разные аккаунты в тестах занимают разные ключи. */
function keyOf(index: number): { readonly secret: Uint8Array; readonly pubkey: string } {
  const secret = new Uint8Array(32).fill(index);
  return { secret, pubkey: Buffer.from(schnorr.getPublicKey(secret)).toString("hex") };
}

/** Завести приглашение прямо в БД (как в `test/register.test.ts`). */
function seedInvite(relay: Relay): { readonly inviteId: string; readonly token: string } {
  const token = `invite-${randomBytes(8).toString("hex")}`;
  const inviteId = `inv-${randomBytes(4).toString("hex")}`;
  const now = Date.now();
  relay.stores.invites.create({
    inviteId,
    tokenHash: hashToken(token),
    createdBy: "admin",
    createdAt: now,
    expiresAt: now + 3_600_000,
  });
  return { inviteId, token };
}

/** Код ошибки из тела ответа. */
function errorOf(response: AltHttpResponse): string {
  return typeof response.json["error"] === "string" ? response.json["error"] : "";
}


describe("alt-auth: вход по ключу (HTTP)", () => {
  let running: RunningRelay;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("challenge → verify выдаёт сессию своей области и пишет аудит", async () => {
    running.relay.stores.authMethods.link("viewer1", "nostr", PUBKEY_HEX, Date.now());
    const challenge = await beginChallenge(running.baseUrl, {
      purpose: "login",
      scope: "viewer",
      returnTo: "/__liveshare/context",
    });
    expect(challenge.response.status).toBe(200);
    expect(challenge.response.json["method"]).toBe("nostr");
    expect(challenge.response.json["label"]).toBe("Nostr");
    expect(challenge.relayUrl).toBe("https://relay.example.test");
    // nonce кладётся в HttpOnly-cookie на путь /__liveshare/auth и совпадает с телом.
    expect(challenge.response.setCookie).toContain("HttpOnly");
    expect(challenge.response.setCookie).toContain("Path=/__liveshare/auth");
    expect(cookieValue(challenge.response.setCookie, "relay_auth_nonce")).toBe(
      challenge.nonce,
    );

    const verified = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      { challengeId: challenge.challengeId, proof: signCurrent(challenge) },
      challenge.nonceCookie,
    );
    expect(verified.status).toBe(200);
    expect(verified.json).toEqual({
      ok: true,
      method: "nostr",
      externalId: PUBKEY_HEX,
      redirect: "/__liveshare/context",
    });
    const sessionToken = cookieValue(verified.setCookie, "relay_viewer_session");
    expect(sessionToken).not.toBe("");
    expect(
      running.relay.sessions.verify(sessionToken, "viewer", Date.now())?.userId,
    ).toBe("viewer1");
    expect(
      running.relay.stores.authMethods.listByUser("viewer1")[0]?.lastUsedAt,
    ).toBeDefined();
    const audit = running.relay.stores.audit
      .listRecent(20)
      .find((event) => event["event"] === "user.signin.alt");
    expect(audit?.["detail"]).toBe("user=viewer1 method=nostr scope=viewer");
  });

  it("повторный verify того же challenge → challenge-invalid", async () => {
    running.relay.stores.authMethods.link("viewer1", "nostr", PUBKEY_HEX, Date.now());
    const challenge = await beginChallenge(running.baseUrl, {
      purpose: "login",
      scope: "viewer",
    });
    const body = { challengeId: challenge.challengeId, proof: signCurrent(challenge) };
    const first = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      body,
      challenge.nonceCookie,
    );
    expect(first.status).toBe(200);
    const second = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      body,
      challenge.nonceCookie,
    );
    expect(second.status).toBe(400);
    expect(errorOf(second)).toBe("challenge-invalid");
  });

  it("verify без cookie nonce и с чужим nonce → challenge-invalid", async () => {
    running.relay.stores.authMethods.link("viewer1", "nostr", PUBKEY_HEX, Date.now());
    const challenge = await beginChallenge(running.baseUrl, {
      purpose: "login",
      scope: "viewer",
    });
    const body = { challengeId: challenge.challengeId, proof: signCurrent(challenge) };
    const withoutCookie = await postAlt(running.baseUrl, "nostr", "verify", body);
    expect(withoutCookie.status).toBe(400);
    expect(errorOf(withoutCookie)).toBe("challenge-invalid");
    const foreign = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      body,
      "relay_auth_nonce=someone-elses-nonce",
    );
    expect(foreign.status).toBe(400);
    expect(errorOf(foreign)).toBe("challenge-invalid");
  });

  it("истёкший challenge → challenge-invalid", async () => {
    running.relay.stores.authMethods.link("viewer1", "nostr", PUBKEY_HEX, Date.now());
    const now = Date.now();
    const nonce = "expired-nonce-1234";
    running.relay.stores.authChallenges.create({
      challengeId: "expired-challenge",
      method: "nostr",
      nonce,
      purpose: "login",
      scope: "viewer",
      createdAt: now - 600_000,
      expiresAt: now - 1_000,
    });
    const proof = signedEvent({
      tags: [
        ["relay", "https://relay.example.test"],
        ["challenge", nonce],
      ],
      created_at: Math.floor(now / 1000),
    });
    const response = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      { challengeId: "expired-challenge", proof },
      `relay_auth_nonce=${nonce}`,
    );
    expect(response.status).toBe(400);
    expect(errorOf(response)).toBe("challenge-invalid");
  });


  it("чужой ключ, удалённый, disabled и banned дают один и тот же not-linked", async () => {
    const now = Date.now();
    const unlinked = keyOf(11);
    const deleted = keyOf(12);
    const disabled = keyOf(13);
    const banned = keyOf(14);
    running.relay.stores.users.create({
      userId: "deleted1",
      subjectId: "deleted1",
      displayName: "Deleted",
      passwordHash: undefined,
      roles: ["viewer"],
      now,
    });
    running.relay.stores.users.softDelete("deleted1", now);
    running.relay.stores.users.create({
      userId: "disabled1",
      subjectId: "disabled1",
      displayName: "Disabled",
      passwordHash: undefined,
      roles: ["viewer"],
      now,
    });
    running.relay.stores.users.updateProfile("disabled1", { disabled: true }, now);
    for (const [userId, key] of [
      ["deleted1", deleted],
      ["disabled1", disabled],
      ["banned1", banned],
    ] as const) {
      running.relay.stores.authMethods.link(userId, "nostr", key.pubkey, now);
    }

    const bodies: string[] = [];
    for (const key of [unlinked, deleted, disabled, banned]) {
      const challenge = await beginChallenge(running.baseUrl, {
        purpose: "login",
        scope: "viewer",
      });
      const response = await postAlt(
        running.baseUrl,
        "nostr",
        "verify",
        { challengeId: challenge.challengeId, proof: signCurrent(challenge, key.secret) },
        challenge.nonceCookie,
      );
      expect(response.status).toBe(401);
      expect(errorOf(response)).toBe("not-linked");
      bodies.push(JSON.stringify(response.json));
    }
    // Ответ не отличается: по нему нельзя понять, есть ли аккаунт с таким ключом.
    expect(new Set(bodies).size).toBe(1);
  });

  it("ключ viewer-аккаунта на owner-scope → not-allowed 403", async () => {
    running.relay.stores.authMethods.link("viewer1", "nostr", PUBKEY_HEX, Date.now());
    const challenge = await beginChallenge(running.baseUrl, {
      purpose: "login",
      scope: "owner",
    });
    const response = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      { challengeId: challenge.challengeId, proof: signCurrent(challenge) },
      challenge.nonceCookie,
    );
    expect(response.status).toBe(403);
    expect(errorOf(response)).toBe("not-allowed");
    expect(response.setCookie).toBe("");
  });

  it("admin-scope при RELAY_ADMIN_UI_ENABLED=false → 404", async () => {
    const challenge = await beginChallenge(running.baseUrl, {
      purpose: "login",
      scope: "admin",
    });
    expect(challenge.response.status).toBe(404);
    expect(errorOf(challenge.response)).toBe("not-found");
  });

  it("admin-scope при включённой панели выдаёт admin-сессию и ведёт в панель", async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
    running = await startRelay({ RELAY_ADMIN_UI_ENABLED: "true" });
    const now = Date.now();
    running.relay.stores.users.create({
      userId: "admin1",
      subjectId: "admin1",
      displayName: "Admin",
      passwordHash: undefined,
      roles: ["admin"],
      now,
    });
    running.relay.stores.authMethods.link("admin1", "nostr", PUBKEY_HEX, now);

    const withReturnTo = await beginChallenge(running.baseUrl, {
      purpose: "login",
      scope: "admin",
      returnTo: "/__liveshare/admin-ui/users",
    });
    expect(withReturnTo.response.status).toBe(200);
    const verified = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      { challengeId: withReturnTo.challengeId, proof: signCurrent(withReturnTo) },
      withReturnTo.nonceCookie,
    );
    expect(verified.status).toBe(200);
    expect(verified.json["redirect"]).toBe("/__liveshare/admin-ui/users");
    const token = cookieValue(verified.setCookie, "relay_admin_session");
    expect(token).not.toBe("");
    expect(running.relay.sessions.verify(token, "admin", Date.now())?.userId).toBe("admin1");

    // Без returnTo админ попадает на корень панели (§1.2).
    const noReturnTo = await beginChallenge(running.baseUrl, {
      purpose: "login",
      scope: "admin",
    });
    const second = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      { challengeId: noReturnTo.challengeId, proof: signCurrent(noReturnTo) },
      noReturnTo.nonceCookie,
    );
    expect(second.json["redirect"]).toBe("/__liveshare/admin-ui/");
  });


  it("link: без сессии → 401, без csrf → 403, успех даёт привязку и аудит", async () => {
    const now = Date.now();
    const anonymous = await beginChallenge(running.baseUrl, { purpose: "link" });
    expect(anonymous.response.status).toBe(401);
    expect(errorOf(anonymous.response)).toBe("sign-in-expired");

    const issued = running.relay.sessions.issue("viewer1", "viewer", now);
    const sessionCookie = `relay_viewer_session=${encodeURIComponent(issued.token)}`;
    const challenge = await beginChallenge(
      running.baseUrl,
      { purpose: "link" },
      sessionCookie,
    );
    expect(challenge.response.status).toBe(200);
    const proof = signCurrent(challenge);
    const cookie = `${challenge.nonceCookie}; ${sessionCookie}`;

    const noCsrf = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      { challengeId: challenge.challengeId, proof },
      cookie,
    );
    expect(noCsrf.status).toBe(403);
    expect(errorOf(noCsrf)).toBe("forbidden");

    const wrongCsrf = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      { challengeId: challenge.challengeId, proof, csrf: "not-the-token" },
      cookie,
    );
    expect(wrongCsrf.status).toBe(403);
    expect(errorOf(wrongCsrf)).toBe("forbidden");

    const ok = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      { challengeId: challenge.challengeId, proof, csrf: issued.csrfToken },
      cookie,
    );
    expect(ok.status).toBe(200);
    expect(ok.json).toEqual({ ok: true, method: "nostr", externalId: PUBKEY_HEX });
    expect(ok.setCookie).toBe("");
    expect(
      running.relay.stores.authMethods.findUserIdByExternalId("nostr", PUBKEY_HEX),
    ).toBe("viewer1");
    const audit = running.relay.stores.audit
      .listRecent(30)
      .find((event) => event["event"] === "user.auth.link");
    expect(audit?.["detail"]).toBe(
      `user=viewer1 method=nostr key=${formatNostrExternalId(PUBKEY_HEX)}`,
    );
  });

  it("link: сессия исчезла между challenge и verify → 401", async () => {
    const issued = running.relay.sessions.issue("viewer1", "viewer", Date.now());
    const sessionCookie = `relay_viewer_session=${encodeURIComponent(issued.token)}`;
    const challenge = await beginChallenge(
      running.baseUrl,
      { purpose: "link" },
      sessionCookie,
    );
    const proof = signCurrent(challenge);
    running.relay.sessions.revokeUser("viewer1");
    const response = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      { challengeId: challenge.challengeId, proof, csrf: issued.csrfToken },
      `${challenge.nonceCookie}; ${sessionCookie}`,
    );
    expect(response.status).toBe(401);
    expect(errorOf(response)).toBe("sign-in-expired");
    expect(
      running.relay.stores.authMethods.findUserIdByExternalId("nostr", PUBKEY_HEX),
    ).toBeUndefined();
  });

  it("link: ключ, занятый другим аккаунтом → external-id-taken", async () => {
    const now = Date.now();
    running.relay.stores.authMethods.link("owner1", "nostr", OTHER_PUBKEY_HEX, now);
    const issued = running.relay.sessions.issue("viewer1", "viewer", now);
    const sessionCookie = `relay_viewer_session=${encodeURIComponent(issued.token)}`;
    const challenge = await beginChallenge(
      running.baseUrl,
      { purpose: "link" },
      sessionCookie,
    );
    const response = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      {
        challengeId: challenge.challengeId,
        proof: signCurrent(challenge, OTHER_SECRET_KEY),
        csrf: issued.csrfToken,
      },
      `${challenge.nonceCookie}; ${sessionCookie}`,
    );
    expect(response.status).toBe(409);
    expect(errorOf(response)).toBe("external-id-taken");
    // Ключ остался за прежним владельцем.
    expect(
      running.relay.stores.authMethods.findUserIdByExternalId("nostr", OTHER_PUBKEY_HEX),
    ).toBe("owner1");
  });

  it("неизвестный метод в пути → method-unavailable, /__liveshare/auth/start не перехватывается", async () => {
    const unknown = await postAlt(running.baseUrl, "webauthn", "challenge", {
      purpose: "login",
      scope: "viewer",
    });
    expect(unknown.status).toBe(409);
    expect(errorOf(unknown)).toBe("method-unavailable");
    // Существующий вход «заново» у viewer-клиента обслуживается как раньше.
    const start = await fetch(`${running.baseUrl}/__liveshare/auth/start?returnTo=%2F`, {
      redirect: "manual",
    });
    expect(start.status).toBe(302);
    expect(start.headers.get("location") ?? "").toContain("/__liveshare/viewer-login");
  });
});


describe("alt-auth: активация приглашения ключом (HTTP)", () => {
  let running: RunningRelay;

  beforeEach(async () => {
    running = await startRelay();
  });

  afterEach(async () => {
    await running.relay.close();
    rmSync(running.dir, { recursive: true, force: true });
  });

  it("валидный invite + ключ → аккаунт активирован, приглашение использовано", async () => {
    const invite = seedInvite(running.relay);
    const challenge = await beginChallenge(running.baseUrl, {
      purpose: "register",
      inviteToken: invite.token,
    });
    expect(challenge.response.status).toBe(200);
    const verified = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      {
        challengeId: challenge.challengeId,
        proof: signCurrent(challenge),
        roles: ["viewer", "owner"],
        login: "nostr-user",
        displayName: "Nostr User",
        inviteToken: invite.token,
      },
      challenge.nonceCookie,
    );
    expect(verified.status).toBe(200);
    expect(verified.json).toEqual({ ok: true, redirect: "/__liveshare/profile?welcome=1" });

    const user = running.relay.users.find("nostr-user");
    expect(user).toBeDefined();
    expect(user?.subjectId).toBe("nostr-user");
    expect(user?.displayName).toBe("Nostr User");
    expect([...(user?.roles ?? [])].sort()).toEqual(["owner", "viewer"]);
    // Пароля нет: аккаунт активирован привязкой ключа.
    expect(user?.passwordHash).toBeUndefined();
    expect(running.relay.stores.users.hasCredential("nostr-user")).toBe(true);
    expect(
      running.relay.stores.authMethods.findUserIdByExternalId("nostr", PUBKEY_HEX),
    ).toBe("nostr-user");
    const used = running.relay.stores.invites.getById(invite.inviteId);
    expect(used?.usedBy).toBe("nostr-user");
    expect(used?.usedAt).toBeDefined();
    const token = cookieValue(verified.setCookie, "relay_viewer_session");
    expect(running.relay.sessions.verify(token, "viewer", Date.now())?.userId).toBe(
      "nostr-user",
    );
    const audit = running.relay.stores.audit
      .listRecent(30)
      .find((event) => event["event"] === "user.register.completed");
    expect(audit?.["detail"]).toBe("user=nostr-user roles=owner,viewer method=nostr");

    // Ссылка мертва: повторный GET — та же заглушка, что у недействительной (§4.1).
    const again = await fetch(
      `${running.baseUrl}/__liveshare/register?token=${invite.token}`,
      { redirect: "manual" },
    );
    expect(again.status).toBe(400);
    expect(await again.text()).toContain(
      "This registration link is invalid or has expired",
    );
    // Повторный verify того же challenge — challenge-invalid.
    const replay = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      {
        challengeId: challenge.challengeId,
        proof: signCurrent(challenge),
        roles: ["viewer"],
        login: "second-account",
        inviteToken: invite.token,
      },
      challenge.nonceCookie,
    );
    expect(replay.status).toBe(400);
    expect(errorOf(replay)).toBe("challenge-invalid");
  });

  it("пустой login генерируется (u-…), пустой displayName равен логину", async () => {
    const invite = seedInvite(running.relay);
    const challenge = await beginChallenge(running.baseUrl, {
      purpose: "register",
      inviteToken: invite.token,
    });
    const verified = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      {
        challengeId: challenge.challengeId,
        proof: signCurrent(challenge),
        roles: ["viewer"],
        login: "",
        displayName: "",
        inviteToken: invite.token,
      },
      challenge.nonceCookie,
    );
    expect(verified.status).toBe(200);
    const login = running.relay.stores.invites.getById(invite.inviteId)?.usedBy ?? "";
    expect(login).toMatch(/^u-[A-Za-z0-9_-]{11}$/u);
    expect(login).toMatch(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/u);
    const user = running.relay.users.find(login);
    expect(user?.subjectId).toBe(login);
    expect(user?.displayName).toBe(login);
  });


  it("ключ занят другим аккаунтом → external-id-taken, приглашение остаётся pending", async () => {
    running.relay.stores.authMethods.link("owner1", "nostr", OTHER_PUBKEY_HEX, Date.now());
    const invite = seedInvite(running.relay);
    const challenge = await beginChallenge(running.baseUrl, {
      purpose: "register",
      inviteToken: invite.token,
    });
    const conflict = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      {
        challengeId: challenge.challengeId,
        proof: signCurrent(challenge, OTHER_SECRET_KEY),
        roles: ["viewer"],
        login: "collide",
        inviteToken: invite.token,
      },
      challenge.nonceCookie,
    );
    expect(conflict.status).toBe(409);
    expect(errorOf(conflict)).toBe("external-id-taken");
    // Транзакция приглашения откатилась целиком.
    expect(running.relay.stores.invites.getById(invite.inviteId)?.usedAt).toBeUndefined();
    expect(running.relay.users.find("collide")).toBeUndefined();

    // Приглашение не потеряно: тот же challenge завершается другим ключом.
    const retry = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      {
        challengeId: challenge.challengeId,
        proof: signCurrent(challenge),
        roles: ["viewer"],
        login: "collide",
        inviteToken: invite.token,
      },
      challenge.nonceCookie,
    );
    expect(retry.status).toBe(200);
    expect(running.relay.users.find("collide")).toBeDefined();
  });

  it("негодный или подменённый токен приглашения → invite-invalid", async () => {
    const bad = await beginChallenge(running.baseUrl, {
      purpose: "register",
      inviteToken: "garbage",
    });
    expect(bad.response.status).toBe(400);
    expect(errorOf(bad.response)).toBe("invite-invalid");

    // Challenge выдан на одно приглашение, verify пришёл с другим токеном.
    const first = seedInvite(running.relay);
    const second = seedInvite(running.relay);
    const challenge = await beginChallenge(running.baseUrl, {
      purpose: "register",
      inviteToken: first.token,
    });
    const swapped = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      {
        challengeId: challenge.challengeId,
        proof: signCurrent(challenge),
        roles: ["viewer"],
        login: "swapped",
        inviteToken: second.token,
      },
      challenge.nonceCookie,
    );
    expect(swapped.status).toBe(400);
    expect(errorOf(swapped)).toBe("invite-invalid");
    expect(running.relay.stores.invites.getById(second.inviteId)?.usedAt).toBeUndefined();
    expect(running.relay.users.find("swapped")).toBeUndefined();
  });

  it("пустые роли → invalid-role, занятый логин → user-exists; приглашение остаётся pending", async () => {
    const invite = seedInvite(running.relay);
    const challenge = await beginChallenge(running.baseUrl, {
      purpose: "register",
      inviteToken: invite.token,
    });
    const proof = signCurrent(challenge);
    const noRoles = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      {
        challengeId: challenge.challengeId,
        proof,
        roles: [],
        login: "fresh",
        inviteToken: invite.token,
      },
      challenge.nonceCookie,
    );
    expect(noRoles.status).toBe(400);
    expect(errorOf(noRoles)).toBe("invalid-role");

    const takenLogin = await postAlt(
      running.baseUrl,
      "nostr",
      "verify",
      {
        challengeId: challenge.challengeId,
        proof,
        roles: ["viewer"],
        login: "owner1",
        inviteToken: invite.token,
      },
      challenge.nonceCookie,
    );
    expect(takenLogin.status).toBe(409);
    expect(errorOf(takenLogin)).toBe("user-exists");
    expect(running.relay.stores.invites.getById(invite.inviteId)?.usedAt).toBeUndefined();
    expect(running.relay.users.find("fresh")).toBeUndefined();
  });
});


describe("alt-auth: конфигурация RELAY_AUTH_METHODS", () => {
  /** Минимальное окружение, проходящее остальные проверки `loadConfig`. */
  function baseEnv(extra: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
    return {
      RELAY_SIGNING_SECRET: randomBytes(32).toString("base64url"),
      RELAY_PUBLIC_URL: "https://relay.example.test",
      ...extra,
    };
  }

  it("по умолчанию альтернативные способы выключены", () => {
    expect(loadConfig(baseEnv({})).authMethods).toEqual([]);
  });

  it("csv разбирается: пробелы и пустые элементы отбрасываются, дубли схлопываются", () => {
    const config = loadConfig(
      baseEnv({ RELAY_AUTH_METHODS: " nostr , , nostr " }),
    );
    expect(config.authMethods).toEqual(["nostr"]);
  });

  it("неизвестный метод → ConfigError со списком известных", () => {
    expect(() => loadConfig(baseEnv({ RELAY_AUTH_METHODS: "webauthn" }))).toThrow(
      /unknown method "webauthn" \(known: nostr\)/u,
    );
  });

  it("nostr без RELAY_PUBLIC_URL → ConfigError", () => {
    const env: NodeJS.ProcessEnv = {
      RELAY_SIGNING_SECRET: randomBytes(32).toString("base64url"),
      RELAY_AUTH_METHODS: "nostr",
    };
    expect(() => loadConfig(env)).toThrow(ConfigError);
    expect(() =>
      loadConfig({ ...env, RELAY_PUBLIC_URL: "https://relay.example.test" }),
    ).not.toThrow();
  });

  it("пустой RELAY_AUTH_METHODS → метод выключен, эндпоинты отвечают method-unavailable", async () => {
    const running = await startRelay({ RELAY_AUTH_METHODS: "" });
    try {
      expect(running.relay.config.authMethods).toEqual([]);
      const challenge = await beginChallenge(running.baseUrl, {
        purpose: "login",
        scope: "viewer",
      });
      expect(challenge.response.status).toBe(409);
      expect(errorOf(challenge.response)).toBe("method-unavailable");
      const verify = await postAlt(
        running.baseUrl,
        "nostr",
        "verify",
        { challengeId: "any", proof: null },
        "relay_auth_nonce=any",
      );
      expect(verify.status).toBe(409);
      expect(errorOf(verify)).toBe("method-unavailable");
      // `/__liveshare/auth/start` — маршрут старого входа по паролю: он не
      // перехватывается ALT-контуром и отдаёт прежний 302 на страницу входа.
      const start = await fetch(
        `${running.baseUrl}/__liveshare/auth/start?returnTo=%2F`,
        { redirect: "manual" },
      );
      expect(start.status).toBe(302);
      expect(start.headers.get("location") ?? "").toContain(
        "/__liveshare/viewer-login",
      );
    } finally {
      await running.relay.close();
      rmSync(running.dir, { recursive: true, force: true });
    }
  });
});

describe("alt-auth: лимитер", () => {
  it("серия proof-invalid упирается в 429 с retry-after", async () => {
    const running = await startRelay({ RELAY_LOGIN_MAX_ATTEMPTS: "3" });
    try {
      for (let attempt = 0; attempt < 3; attempt += 1) {
        const challenge = await beginChallenge(running.baseUrl, {
          purpose: "login",
          scope: "viewer",
        });
        expect(challenge.response.status).toBe(200);
        const response = await postAlt(
          running.baseUrl,
          "nostr",
          "verify",
          { challengeId: challenge.challengeId, proof: { garbage: true } },
          challenge.nonceCookie,
        );
        expect(response.status).toBe(401);
        expect(errorOf(response)).toBe("proof-invalid");
      }
      const raw = await fetch(`${running.baseUrl}/__liveshare/auth/nostr/challenge`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ purpose: "login", scope: "viewer" }),
      });
      expect(raw.status).toBe(429);
      expect(Number(raw.headers.get("retry-after"))).toBeGreaterThan(0);
      expect((await raw.json()) as unknown).toEqual({ error: "rate-limited" });
      const blocked = await postAlt(
        running.baseUrl,
        "nostr",
        "verify",
        { challengeId: "any", proof: null },
      );
      expect(blocked.status).toBe(429);
      expect(errorOf(blocked)).toBe("rate-limited");
    } finally {
      await running.relay.close();
      rmSync(running.dir, { recursive: true, force: true });
    }
  });

  it("квота challenge: каждый запрос пишет строку в auth_challenges, поэтому после лимита — 429", async () => {
    const running = await startRelay();
    try {
      const challenge = (): Promise<Response> =>
        fetch(`${running.baseUrl}/__liveshare/auth/nostr/challenge`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ purpose: "login", scope: "viewer" }),
        });
      for (let attempt = 0; attempt < CHALLENGE_RATE_LIMIT_MAX; attempt += 1) {
        const response = await challenge();
        expect(response.status).toBe(200);
      }
      // Логин-лимитер не тронут: он считает только неудачные verify.
      expect(running.relay.limiter.isBlocked("127.0.0.1", Date.now())).toBe(false);
      const limited = await challenge();
      expect(limited.status).toBe(429);
      expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
      expect((await limited.json()) as unknown).toEqual({ error: "rate-limited" });
      // Квота challenge не мешает обычному входу по паролю: свой счётчик.
      const viewerLogin = await fetch(
        `${running.baseUrl}/__liveshare/auth/start?returnTo=%2F`,
        { redirect: "manual" },
      );
      expect(viewerLogin.status).toBe(302);
    } finally {
      await running.relay.close();
      rmSync(running.dir, { recursive: true, force: true });
    }
  });
});


describe("alt-auth: клиентская разметка", () => {
  it("блок несёт параметры в data-* и экранирует значения", () => {
    const html = renderAltAuthBlock({
      method: nostrAltAuthMethod,
      purpose: "login",
      scope: "viewer",
      returnTo: '/x?a=1&b="2"',
    });
    expect(html).toContain("data-alt-auth");
    expect(html).toContain('data-method="nostr"');
    expect(html).toContain('data-purpose="login"');
    expect(html).toContain('data-scope="viewer"');
    expect(html).toContain('data-challenge-url="/__liveshare/auth/nostr/challenge"');
    expect(html).toContain('data-verify-url="/__liveshare/auth/nostr/verify"');
    expect(html).toContain('data-return-to="/x?a=1&amp;b=&quot;2&quot;"');
    expect(html).toContain("Sign in with Nostr");
    expect(html).toContain(NOSTR_CLIENT_HINT);
    expect(html).toContain('aria-live="polite"');
  });

  it("подпись кнопки зависит от назначения", () => {
    const register = renderAltAuthBlock({
      method: nostrAltAuthMethod,
      purpose: "register",
      inviteToken: "invite-token",
    });
    expect(register).toContain("Activate with Nostr");
    expect(register).toContain('data-invite-token="invite-token"');
    const link = renderAltAuthBlock({
      method: nostrAltAuthMethod,
      purpose: "link",
      csrf: "csrf-token",
    });
    expect(link).toContain("Link Nostr");
    expect(link).toContain('data-csrf="csrf-token"');
    expect(link).not.toContain('data-scope=');
  });

  it("скрипт статический: без innerHTML, хранилищ и подстановок из запроса", () => {
    const script = renderAltAuthScript();
    expect(script.startsWith("<script>")).toBe(true);
    expect(script.endsWith("</script>")).toBe(true);
    expect(script).toContain("data-alt-auth");
    expect(script).not.toContain("innerHTML");
    expect(script).not.toContain("localStorage");
    expect(script).not.toContain("sessionStorage");
    // Тексты ошибок берутся из того же словаря, что и на сервере.
    expect(script).toContain(ALT_AUTH_ERRORS["proof-invalid"].message);
    expect(script).toContain(ALT_AUTH_ERRORS["rate-limited"].message);
  });

  it("скрипт подписывает challenge одним signEvent: без WebCrypto и без поиска полей по всему документу", () => {
    const script = renderAltAuthScript();
    // NIP-07: расширение само считает id и pubkey — странице это не нужно, а
    // `crypto.subtle` вне HTTPS вообще недоступен.
    expect(script).toContain("window.nostr.signEvent(");
    expect(script).not.toContain("crypto.subtle");
    expect(script).not.toContain("getPublicKey");
    expect(script).not.toContain("TextEncoder");
    // Поля регистрации берутся из формы логина, а не из всего документа.
    expect(script).toContain("login.form");
    expect(script).toContain("root.querySelectorAll");
    expect(script).toContain("root.querySelector");
  });
});

describe("alt-auth: кнопки на страницах входа", () => {
  it("owner-login и viewer-login показывают кнопку метода только когда он включён", async () => {
    const on = await startRelay();
    try {
      const ownerHtml = await (
        await fetch(`${on.baseUrl}/__liveshare/owner-login?returnTo=%2Fapp`)
      ).text();
      expect(ownerHtml).toContain("Sign in with Nostr");
      expect(ownerHtml).toContain('data-scope="owner"');
      expect(ownerHtml).toContain('data-return-to="/app"');
      const viewerHtml = await (
        await fetch(`${on.baseUrl}/__liveshare/viewer-login?returnTo=%2Fpage`)
      ).text();
      expect(viewerHtml).toContain("Sign in with Nostr");
      expect(viewerHtml).toContain('data-scope="viewer"');
    } finally {
      await on.relay.close();
      rmSync(on.dir, { recursive: true, force: true });
    }

    const off = await startRelay({ RELAY_AUTH_METHODS: "" });
    try {
      const ownerHtml = await (
        await fetch(`${off.baseUrl}/__liveshare/owner-login`)
      ).text();
      expect(ownerHtml).not.toContain("Sign in with Nostr");
      const viewerHtml = await (
        await fetch(`${off.baseUrl}/__liveshare/viewer-login`)
      ).text();
      expect(viewerHtml).not.toContain("Sign in with Nostr");
    } finally {
      await off.relay.close();
      rmSync(off.dir, { recursive: true, force: true });
    }
  });
});

