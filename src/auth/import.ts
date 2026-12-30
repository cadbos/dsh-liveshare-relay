/**
 * Импорт пользователей из users.yaml в SQLite.
 *
 * YAML остаётся источником первичного сида и доливки новых аккаунтов: импорт
 * выполняется на каждом старте, новые пользователи добавляются, уже существующие
 * (по `user_id`, включая мягко удалённых) игнорируются — роли, пароль, `disabled`
 * и `deleted_at` из БД файлом не перетираются. Поэтому понижённый, забаненный или
 * удалённый в панели админ не «воскресает» от рестарта: восстановление — только
 * явным `Restore`/`relay user restore`.
 *
 * Запись идёт одной транзакцией ({@link UserStore.importUsers}): прерванный
 * импорт откатывается целиком. Ошибка формата файла при пустой таблице роняет
 * старт (`UsersFileError`) — поднимать релей без единого пользователя не из чего;
 * при непустой таблице та же ошибка становится предупреждением в лог: опечатка в
 * YAML не должна ронять рабочий релей.
 */

import { existsSync } from "node:fs";
import { isValidIdentifier, isValidSubjectId } from "../admin/identifiers.js";
import type { Logger } from "../log/index.js";
import type {
  AuthMethodStore,
  ImportAuthMethod,
  ImportUserRecord,
  ImportUsersResult,
  UserStore,
} from "../store/index.js";
import { NOSTR_METHOD_ID, normalizeNostrExternalId } from "./alt/nostr.js";
import { loadUsers, UsersFileError, type UserRecord } from "./users.js";

/** Логгер импорта: достаточно `info` и `warn` (в тестах — заглушка). */
export type ImportLogger = Pick<Logger, "info" | "warn">;

/** Причина, по которой запись из файла не импортируется. */
export type ImportSkipReason =
  | "invalid-user-id"
  | "invalid-subject-id"
  | "duplicate-subject"
  | "invalid-nostr-pubkey"
  | "duplicate-nostr-pubkey";

/** Найденная проблема записи (для fail-fast и предупреждения). */
interface ImportProblem {
  readonly reason: ImportSkipReason;
  readonly message: string;
  /** Занявший идентификатор `userId` (только для `duplicate-subject`). */
  readonly ownerId?: string;
}

/**
 * Проверить новую запись по правилам §1.4/§1.6.
 *
 * Уже существующие в БД записи проверяются вызывающим кодом и пропускаются
 * молча, ещё до валидации: legacy-значения (`Alice`, `user@example.com`)
 * продолжают жить в таблице и не должны давать предупреждений на каждом старте.
 * @param users - хранилище пользователей.
 * @param authMethods - хранилище привязок ключей (проверка занятости ключа).
 * @param record - запись из файла.
 * @param pendingSubjects - `subjectId` уже принятых в этом проходе записей.
 * @param pendingKeys - внешние ключи уже принятых в этом проходе записей.
 * @returns проблема и/или нормализованная привязка ключа.
 */
function checkRecord(
  users: UserStore,
  authMethods: AuthMethodStore | undefined,
  record: UserRecord,
  pendingSubjects: ReadonlyMap<string, string>,
  pendingKeys: ReadonlyMap<string, string>,
): { readonly problem?: ImportProblem; readonly binding?: ImportAuthMethod } {
  if (!isValidIdentifier(record.userId)) {
    return {
      problem: {
        reason: "invalid-user-id",
        message: `user ${record.userId}: invalid user id (expected [A-Za-z0-9][A-Za-z0-9_.-]{0,63})`,
      },
    };
  }
  if (!isValidSubjectId(record.subjectId)) {
    return {
      problem: {
        reason: "invalid-subject-id",
        message: `user ${record.userId}: invalid subject id ${record.subjectId} (expected [A-Za-z0-9][A-Za-z0-9_.-]{0,63})`,
      },
    };
  }
  const owner =
    users.findBySubjectId(record.subjectId)?.userId ??
    pendingSubjects.get(record.subjectId);
  if (owner !== undefined) {
    return {
      problem: {
        reason: "duplicate-subject",
        message: `user ${record.userId}: subject id ${record.subjectId} is already used by ${owner}`,
        ownerId: owner,
      },
    };
  }
  if (record.nostrPubkey === undefined || record.nostrPubkey === "") return {};
  // Негодный ключ — ошибка формата записи (§1.4): при пустой таблице это
  // `UsersFileError`, при непустой — пропуск записи с предупреждением.
  const externalId = normalizeNostrExternalId(record.nostrPubkey);
  if (externalId === undefined) {
    return {
      problem: {
        reason: "invalid-nostr-pubkey",
        message: `user ${record.userId}: invalid nostrPubkey (expected npub1… or 64 hex characters)`,
      },
    };
  }
  const keyOwner =
    authMethods?.findUserIdByExternalId(NOSTR_METHOD_ID, externalId) ??
    pendingKeys.get(externalId);
  if (keyOwner !== undefined) {
    return {
      problem: {
        reason: "duplicate-nostr-pubkey",
        message: `user ${record.userId}: nostr public key is already linked to ${keyOwner}`,
        ownerId: keyOwner,
      },
    };
  }
  return { binding: { method: NOSTR_METHOD_ID, externalId } };
}

/**
 * Превратить запись файла в запись импорта (с нормализованной привязкой ключа).
 * @param record - запись из users.yaml.
 * @param binding - нормализованный внешний ключ (или undefined).
 * @returns запись для `UserStore.importUsers`.
 */
function toImportRecord(
  record: UserRecord,
  binding: ImportAuthMethod | undefined,
): ImportUserRecord {
  return {
    userId: record.userId,
    subjectId: record.subjectId,
    displayName: record.displayName,
    passwordHash: record.passwordHash,
    roles: record.roles,
    ...(record.disabled === true ? { disabled: true } : {}),
    ...(binding === undefined ? {} : { authMethods: [binding] }),
  };
}

/**
 * Импортировать записи в таблицу пользователей.
 *
 * Существующие пользователи (в том числе мягко удалённые) пропускаются: файл
 * читается на каждом старте, и его наличие не должно ничего перетирать. Новые
 * записи проверяются по правилам §1.4/§1.6: при пустой таблице проблема записи —
 * это `UsersFileError` (релей не должен подняться с усечённым списком), при
 * непустой — пропуск с предупреждением `users.import.skipped`.
 * @param users - хранилище пользователей.
 * @param records - записи из файла.
 * @param now - текущее время.
 * @param logger - логгер (`users.imported`, `users.import.skipped`).
 * @param authMethods - хранилище привязок ключей: нужно для `nostrPubkey`
 *   (проверка занятости ключа и запись привязки, §1.4). Без него поле
 *   игнорируется — старые вызовы продолжают работать.
 * @returns сколько записей добавлено и сколько пропущено.
 * @throws {UsersFileError} таблица пуста, а запись не проходит проверку.
 */
export function importUsersFromRecords(
  users: UserStore,
  records: readonly UserRecord[],
  now: number,
  logger?: ImportLogger,
  authMethods?: AuthMethodStore,
): ImportUsersResult {
  const failFast = users.isEmpty();
  const accepted: ImportUserRecord[] = [];
  const pendingSubjects = new Map<string, string>();
  const pendingKeys = new Map<string, string>();
  let skipped = 0;
  for (const record of records) {
    // Штатный пропуск: пользователь уже есть (в том числе мягко удалён).
    if (users.find(record.userId) !== undefined) {
      skipped += 1;
      continue;
    }
    const checked = checkRecord(
      users,
      authMethods,
      record,
      pendingSubjects,
      pendingKeys,
    );
    if (checked.problem !== undefined) {
      if (failFast) throw new UsersFileError(checked.problem.message);
      skipped += 1;
      logger?.warn("users.import.skipped", checked.problem.message, {
        detail: {
          reason: checked.problem.reason,
          userId: record.userId,
          subjectId: record.subjectId,
          ...(checked.problem.ownerId === undefined
            ? {}
            : { ownerId: checked.problem.ownerId }),
        },
      });
      continue;
    }
    pendingSubjects.set(record.subjectId, record.userId);
    // Ключ без хранилища привязок импортировать некуда: запись проходит без него.
    const binding = authMethods === undefined ? undefined : checked.binding;
    if (binding !== undefined) pendingKeys.set(binding.externalId, record.userId);
    accepted.push(toImportRecord(record, binding));
  }
  const imported = users.importUsers(accepted, now);
  const result: ImportUsersResult = {
    added: imported.added,
    skipped: skipped + imported.skipped,
  };
  if (result.added > 0 || result.skipped > 0) {
    logger?.info(
      "users.imported",
      `imported ${String(result.added)}, skipped ${String(result.skipped)}`,
      { detail: { added: result.added, skipped: result.skipped } },
    );
  }
  return result;
}

/**
 * Импортировать пользователей из YAML при старте релея.
 *
 * Файл читается на каждом старте: новые записи добавляются, существующие
 * (включая мягко удалённых) не трогаются. Отсутствующий файл — не ошибка.
 * @param users - хранилище пользователей.
 * @param usersFile - путь к users.yaml (пустая строка — импорт не нужен).
 * @param now - текущее время.
 * @param logger - логгер (`users.imported`, `users.import.skipped`,
 *   `users.import.failed`).
 * @param authMethods - хранилище привязок ключей (для `nostrPubkey`, §1.4).
 * @returns сколько пользователей добавлено.
 * @throws {UsersFileError} таблица пуста, а файл невалиден (fail-fast).
 */
export function bootstrapUsersFromYaml(
  users: UserStore,
  usersFile: string,
  now: number,
  logger?: ImportLogger,
  authMethods?: AuthMethodStore,
): number {
  if (usersFile === "" || !existsSync(usersFile)) return 0;
  const failFast = users.isEmpty();
  let records: UserRecord[];
  try {
    records = loadUsers(usersFile);
  } catch (error) {
    // Пустая таблица: поднимать релей не с кем — ошибка файла роняет старт.
    if (failFast || !(error instanceof UsersFileError)) throw error;
    logger?.warn("users.import.failed", `${usersFile}: ${error.message}`, {
      detail: { path: usersFile },
    });
    return 0;
  }
  return importUsersFromRecords(users, records, now, logger, authMethods).added;
}
