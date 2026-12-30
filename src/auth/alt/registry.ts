/**
 * Реестр альтернативных способов входа (`RELAY_AUTH_METHODS`).
 *
 * Два уровня видимости метода — их важно не путать:
 * - **известен сборке** (`known`) — есть в `buildAltAuthMethods()`. Нужен при
 *   привязке ключа (панель, профиль, CLI, `users.yaml`): привязать ключ можно и к
 *   выключенному методу, привязка «спит» до его включения;
 * - **включён** (`get`/`list`/`has`/`ids`) — перечислен в `RELAY_AUTH_METHODS`.
 *   Только включённые методы показывают кнопку входа и принимают challenge/verify.
 *
 * Неизвестный id в `RELAY_AUTH_METHODS` — ошибка конфигурации на старте (fail-fast).
 * Неизвестный `method` в строке БД метода не находит (`get` → undefined), поэтому
 * вход по такой привязке невозможен — fail-closed, как и у неизвестного scope.
 *
 * Новый метод = новый файл `src/auth/alt/<id>.ts` + строка в `KNOWN_ALT_METHODS` +
 * id в `RELAY_AUTH_METHODS`: страницы, сервис и маршруты не меняются, потому что
 * работают только с реестром.
 */

import { ConfigError } from "../../config/index.js";
import { nostrAltAuthMethod } from "./nostr.js";
import type { AltAuthMethod } from "./types.js";

/** Методы, известные сборке (порядок = порядок кнопок на страницах входа). */
const KNOWN_ALT_METHODS: readonly AltAuthMethod[] = [nostrAltAuthMethod];

/**
 * Собрать методы, известные сборке.
 * @returns методы в порядке объявления (независимо от `RELAY_AUTH_METHODS`).
 */
export function buildAltAuthMethods(): readonly AltAuthMethod[] {
  return [...KNOWN_ALT_METHODS];
}

/** Реестр альтернативных способов входа. */
export class AltAuthRegistry {
  private readonly byId = new Map<string, AltAuthMethod>();
  private readonly enabledIds = new Set<string>();

  /**
   * @param methods - методы, известные сборке.
   * @param enabledIds - id включённых методов (`RELAY_AUTH_METHODS`).
   * @throws {ConfigError} если в `enabledIds` есть неизвестный сборке метод.
   */
  constructor(methods: readonly AltAuthMethod[], enabledIds: readonly string[]) {
    for (const method of methods) this.byId.set(method.id, method);
    for (const id of enabledIds) {
      if (!this.byId.has(id)) {
        const known = [...this.byId.keys()];
        throw new ConfigError(
          `RELAY_AUTH_METHODS: unknown method "${id}" (known: ${known.length === 0 ? "none" : known.join(", ")})`,
        );
      }
      this.enabledIds.add(id);
    }
  }

  /**
   * Известен ли метод сборке (независимо от `RELAY_AUTH_METHODS`).
   * @param id - id метода.
   * @returns true, если метод есть в сборке.
   */
  known(id: string): boolean {
    return this.byId.has(id);
  }

  /**
   * Включён ли метод.
   * @param id - id метода.
   * @returns true, только если метод и известен сборке, и включён конфигом.
   */
  has(id: string): boolean {
    return this.enabledIds.has(id) && this.byId.has(id);
  }

  /**
   * Метод, известный сборке (независимо от `RELAY_AUTH_METHODS`).
   *
   * Нужен при привязке ключа: админ-панель, CLI и импорт `users.yaml` умеют
   * привязать ключ и к выключенному методу — привязка «спит» до включения (§8.3).
   * @param id - id метода.
   * @returns метод или undefined, если сборка такого не знает.
   */
  knownMethod(id: string): AltAuthMethod | undefined {
    return this.byId.get(id);
  }

  /**
   * Получить включённый метод по id.
   * @param id - id метода.
   * @returns метод; выключенный или неизвестный → undefined.
   */
  get(id: string): AltAuthMethod | undefined {
    if (!this.has(id)) return undefined;
    return this.byId.get(id);
  }

  /**
   * Включённые методы в порядке сборки.
   * @returns методы для кнопок на страницах входа.
   */
  list(): AltAuthMethod[] {
    return [...this.byId.values()].filter((method) => this.enabledIds.has(method.id));
  }

  /** Id включённых методов. */
  ids(): string[] {
    return this.list().map((method) => method.id);
  }

  /** Id методов, известных сборке (для сообщений об ошибке и привязки ключей). */
  knownIds(): string[] {
    return [...this.byId.keys()];
  }
}
