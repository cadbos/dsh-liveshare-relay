/**
 * Метод альтернативного входа `nostr`: подпись challenge ключом пользователя.
 *
 * Формат события — NIP-42 (`kind 22242`) с тегами `relay` и `challenge`: так
 * подпись, сделанная для будущих nostr-релеев, остаётся совместимой, а собственные
 * правила релея добавляют только окно `created_at`. Подписывает браузерное
 * расширение с NIP-07 (nos2x, Alby и т.п.), приватный ключ на релей не попадает
 * никогда — сюда приходит только публичное событие и подпись.
 *
 * Проверка fail-closed и без обращений к БД: сначала форматы и лимиты полей
 * (дешёвая защита до криптографии), затем смысл события и привязка к сообщению
 * релея, и только потом пересчёт `id` и `schnorr.verify` (BIP-340). Присланному
 * `id` не доверяем: он пересчитывается из полей события по NIP-01.
 */

import { createHash } from "node:crypto";
import { schnorr } from "@noble/curves/secp256k1.js";
import { bech32 } from "@scure/base";
import { safeEqual } from "../../shared/crypto.js";
import type { AltAuthMethod, AltVerifyInput, AltVerifyResult } from "./types.js";

/** Id метода в `RELAY_AUTH_METHODS`, `user_auth_methods.method` и аудите. */
export const NOSTR_METHOD_ID = "nostr";

/** Название метода для кнопок входа и списков способов. */
export const NOSTR_METHOD_LABEL = "Nostr";

/** Подсказка под кнопкой входа: чем подписывать. */
export const NOSTR_CLIENT_HINT = "Install a NIP-07 signer extension such as nos2x";

/** Тип события NIP-42 (аутентификация на релее). */
export const NOSTR_EVENT_KIND = 22242;

/**
 * Допустимое расхождение `created_at` события с моментом выдачи challenge (мс).
 *
 * Не настраивается намеренно: это окно против повторного использования старого
 * подписанного события, а не пользовательская ручка.
 */
export const NOSTR_CREATED_AT_WINDOW_MS = 300_000;

/** Префикс bech32 для публичного ключа Nostr (`npub1…`). */
export const NOSTR_NPUB_PREFIX = "npub";

/** Длина публичного ключа в байтах (x-only secp256k1). */
const PUBKEY_BYTES = 32;

/** Предел длины ввода внешнего ключа: и hex (64), и `npub1…` (63) в него укладываются. */
const MAX_EXTERNAL_ID_LENGTH = 128;

/** Предел bech32-строки (BIP-173) — `npub1…` занимает 63 символа. */
const BECH32_LIMIT = 90;

/** Формат `pubkey`/`id` события: только нижний hex, как в NIP-01. */
const HEX64_PATTERN = /^[0-9a-f]{64}$/u;

/** Формат `sig`: 64 байта компактной подписи BIP-340. */
const HEX128_PATTERN = /^[0-9a-f]{128}$/u;

/** Формат ручного ввода hex-ключа: регистр не важен, нормализуется в нижний. */
const HEX64_ANY_CASE_PATTERN = /^[0-9a-fA-F]{64}$/u;

/** Лимиты полей события: защита от «огромных» proof до криптографии. */
const MAX_EVENT_TAGS = 32;
const MAX_TAG_ENTRIES = 8;
const MAX_TAG_VALUE_LENGTH = 256;

/** Поля события, участвующие в пересчёте `id` по NIP-01. */
export interface NostrEventFields {
  /** Тип события. */
  readonly kind: number;
  /** Содержимое; для NIP-42 всегда пустая строка. */
  readonly content: string;
  /** Теги события: массив массивов строк. */
  readonly tags: readonly (readonly string[])[];
  /** Время создания события, секунды Unix. */
  readonly created_at: number;
  /** Публичный ключ автора, 64 hex-символа. */
  readonly pubkey: string;
}

/** Подписанное событие: поля плюс `id` и подпись. */
export interface NostrSignedEvent extends NostrEventFields {
  /** Идентификатор события: sha256 канонической сериализации по NIP-01. */
  readonly id: string;
  /** Подпись Schnorr (BIP-340), 128 hex-символов. */
  readonly sig: string;
}

/**
 * Пересчитать `id` события по NIP-01.
 *
 * Хешируется `[0, pubkey, created_at, kind, tags, content]` в канонической
 * JSON-сериализации — ровно то, что подписывают браузерные расширения.
 * @param event - поля события.
 * @returns sha256 в нижнем hex.
 */
export function computeNostrEventId(event: NostrEventFields): string {
  const serialized = JSON.stringify([
    0,
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ]);
  return createHash("sha256").update(serialized, "utf8").digest("hex");
}

/**
 * Нормализовать внешний ключ Nostr: `npub1…` или hex → нижний hex.
 * @param raw - ввод пользователя или администратора (пробелы по краям отбрасываются).
 * @returns 64 hex-символа или undefined, если это не публичный ключ.
 */
export function normalizeNostrExternalId(raw: string): string | undefined {
  const value = raw.trim();
  if (value.length === 0 || value.length > MAX_EXTERNAL_ID_LENGTH) return undefined;
  if (HEX64_ANY_CASE_PATTERN.test(value)) return value.toLowerCase();
  if (!value.toLowerCase().startsWith(`${NOSTR_NPUB_PREFIX}1`)) return undefined;
  const decoded = bech32.decodeUnsafe(value, BECH32_LIMIT);
  if (decoded === undefined || decoded.prefix !== NOSTR_NPUB_PREFIX) return undefined;
  let bytes: Uint8Array;
  try {
    bytes = bech32.fromWords(decoded.words);
  } catch {
    return undefined;
  }
  if (bytes.length !== PUBKEY_BYTES) return undefined;
  return Buffer.from(bytes).toString("hex");
}

/**
 * Показать внешний ключ как `npub1…` (для интерфейса, аудита и CLI).
 *
 * Значение, которое не является hex-ключом, возвращается как есть: подменять
 * чужую строку «красивым» представлением нельзя — её показывают в списке как есть.
 * @param externalId - канонический внешний ключ.
 * @returns `npub1…` или исходная строка.
 */
export function formatNostrExternalId(externalId: string): string {
  const hex = externalId.trim().toLowerCase();
  if (!HEX64_PATTERN.test(hex)) return externalId;
  return bech32.encode(NOSTR_NPUB_PREFIX, bech32.toWords(Buffer.from(hex, "hex")), BECH32_LIMIT);
}

/** Разобрать теги события с проверкой типов и лимитов. */
function parseTags(value: unknown): string[][] | undefined {
  if (!Array.isArray(value) || value.length > MAX_EVENT_TAGS) return undefined;
  const tags: string[][] = [];
  for (const rawTag of value as unknown[]) {
    if (!Array.isArray(rawTag)) return undefined;
    const entries = rawTag as unknown[];
    if (entries.length === 0 || entries.length > MAX_TAG_ENTRIES) return undefined;
    const tag: string[] = [];
    for (const entry of entries) {
      if (typeof entry !== "string" || entry.length > MAX_TAG_VALUE_LENGTH) return undefined;
      tag.push(entry);
    }
    tags.push(tag);
  }
  return tags;
}

/**
 * Разобрать `proof` как событие NIP-42.
 *
 * Проверяются только типы, форматы и лимиты полей — без криптографии; смысловые
 * проверки (привязка к сообщению, окно времени, подпись) идут после.
 * @param proof - значение из тела запроса.
 * @returns разобранное событие или undefined.
 */
function parseSignedEvent(proof: unknown): NostrSignedEvent | undefined {
  if (typeof proof !== "object" || proof === null || Array.isArray(proof)) return undefined;
  const record = proof as Record<string, unknown>;
  const tags = parseTags(record["tags"]);
  if (tags === undefined) return undefined;
  const kind = record["kind"];
  const content = record["content"];
  const createdAt = record["created_at"];
  const pubkey = record["pubkey"];
  const id = record["id"];
  const sig = record["sig"];
  if (typeof kind !== "number" || kind !== NOSTR_EVENT_KIND) return undefined;
  if (content !== "") return undefined;
  if (typeof createdAt !== "number" || !Number.isSafeInteger(createdAt) || createdAt <= 0)
    return undefined;
  if (typeof pubkey !== "string" || !HEX64_PATTERN.test(pubkey)) return undefined;
  if (typeof id !== "string" || !HEX64_PATTERN.test(id)) return undefined;
  if (typeof sig !== "string" || !HEX128_PATTERN.test(sig)) return undefined;
  return { kind, content, tags, created_at: createdAt, pubkey, id, sig };
}

/** Найти единственное значение тега с данным именем; дубликат — отказ. */
function singleTagValue(tags: readonly (readonly string[])[], name: string): string | undefined {
  let found: string | undefined;
  for (const tag of tags) {
    if (tag[0] !== name) continue;
    if (found !== undefined) return undefined;
    found = tag[1] ?? "";
  }
  return found;
}


/** Отказ проверки — один и тот же результат на любую причину. */
const PROOF_INVALID: AltVerifyResult = { ok: false, reason: "proof-invalid" };

/**
 * Проверить доказательство владения ключом Nostr.
 *
 * Порядок проверок: форматы и лимиты → смысл события и привязка к сообщению релея
 * → `id` пересчитывается из полей → `schnorr.verify` → при заданном
 * `expectedExternalId` ключ обязан совпасть с ожидаемым.
 *
 * Окно `created_at` отсчитывается от `message.issuedAt`: контракт `AltVerifyInput`
 * не передаёт отдельного `now`, а challenge живёт 5 минут — та же точка отсчёта,
 * но без обращения к системным часам внутри чистой проверки.
 * @param input - сообщение и доказательство.
 * @returns внешний ключ (нижний hex) при успехе.
 */
export function verifyNostrProof(input: AltVerifyInput): AltVerifyResult {
  const event = parseSignedEvent(input.proof);
  if (event === undefined) return PROOF_INVALID;

  const relayValue = singleTagValue(event.tags, "relay");
  if (relayValue === undefined || relayValue !== input.message.relayUrl) return PROOF_INVALID;
  const challengeValue = singleTagValue(event.tags, "challenge");
  if (challengeValue === undefined || !safeEqual(challengeValue, input.message.nonce))
    return PROOF_INVALID;

  const skewMs = Math.abs(event.created_at * 1000 - input.message.issuedAt);
  if (!Number.isFinite(skewMs) || skewMs > NOSTR_CREATED_AT_WINDOW_MS) return PROOF_INVALID;

  if (!safeEqual(computeNostrEventId(event), event.id)) return PROOF_INVALID;

  let signatureValid: boolean;
  try {
    signatureValid = schnorr.verify(
      Buffer.from(event.sig, "hex"),
      Buffer.from(event.id, "hex"),
      Buffer.from(event.pubkey, "hex"),
    );
  } catch {
    return PROOF_INVALID;
  }
  if (!signatureValid) return PROOF_INVALID;

  if (input.expectedExternalId !== undefined) {
    const expected = normalizeNostrExternalId(input.expectedExternalId);
    if (expected === undefined || !safeEqual(expected, event.pubkey)) return PROOF_INVALID;
  }

  return { ok: true, externalId: event.pubkey };
}

/** Метод альтернативного входа `nostr`. */
export const nostrAltAuthMethod: AltAuthMethod = {
  id: NOSTR_METHOD_ID,
  label: NOSTR_METHOD_LABEL,
  clientHint: NOSTR_CLIENT_HINT,
  normalizeExternalId: normalizeNostrExternalId,
  formatExternalId: formatNostrExternalId,
  async verify(input: AltVerifyInput): Promise<AltVerifyResult> {
    return verifyNostrProof(input);
  },
};

