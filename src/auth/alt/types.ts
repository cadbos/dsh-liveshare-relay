/**
 * Контракт альтернативного способа входа — входа по ключу, которым владеет сам
 * пользователь (сейчас это `nostr`, см. `./nostr.ts`).
 *
 * Базовый контур (`AuthProvider`, `src/auth/providers/*`) для этого не годится и не
 * меняется: его `AuthRequest` требует `userId` **до** аутентификации и присылает
 * секрет одним запросом, а при входе по ключу личность определяется ключом и шагов
 * два — релей выдаёт одноразовый nonce (challenge), браузер подписывает его ключом
 * пользователя, релей проверяет подпись (verify).
 *
 * Метод не имеет права обращаться к БД и вообще иметь побочные эффекты: `verify` —
 * чистая проверка формата и криптографии. Все записи (потребление challenge,
 * сессии, привязки) делает сервис `AltAuthService` (`src/auth/alt/service.ts`),
 * поэтому побочные эффекты всегда идут одной транзакцией с потреблением challenge.
 */

/** Сообщение, которое пользователь подписывает своим ключом. */
export interface AltChallengeMessage {
  /** Одноразовый nonce, выданный релеем. */
  readonly nonce: string;
  /** Публичный адрес релея (`RELAY_PUBLIC_URL`) — привязывает подпись к домену. */
  readonly relayUrl: string;
  /** Время выдачи challenge (мс). */
  readonly issuedAt: number;
  /** Время истечения challenge (мс). */
  readonly expiresAt: number;
}

/** Вход в `AltAuthMethod.verify`. */
export interface AltVerifyInput {
  /** Сообщение, которое должно быть подписано. */
  readonly message: AltChallengeMessage;
  /** Доказательство владения ключом; формат разбирает только сам метод. */
  readonly proof: unknown;
  /**
   * Ожидаемый внешний ключ (привязка): если задан, подпись должна быть сделана
   * именно им. Ключ может прийти в любом принимаемом методом виде.
   */
  readonly expectedExternalId?: string;
}

/** Результат проверки доказательства владения ключом. */
export type AltVerifyResult =
  | { readonly ok: true; readonly externalId: string }
  | { readonly ok: false; readonly reason: "proof-invalid" };

/** Альтернативный способ входа (метод). */
export interface AltAuthMethod {
  /** Стабильный id: значение `RELAY_AUTH_METHODS` и `user_auth_methods.method`. */
  readonly id: string;
  /** Название для кнопки входа и списка способов. */
  readonly label: string;
  /** Подсказка под кнопкой: какое расширение или приложение подходит. */
  readonly clientHint: string;
  /**
   * Нормализовать ручной ввод в канонический `external_id`.
   * @param raw - строка, введённая пользователем или администратором.
   * @returns канонический ключ или undefined, если ввод невалиден.
   */
  normalizeExternalId(raw: string): string | undefined;
  /**
   * Короткое представление ключа для интерфейса и аудита.
   * @param externalId - канонический внешний ключ.
   * @returns человекочитаемая строка.
   */
  formatExternalId(externalId: string): string;
  /**
   * Проверить владение ключом. Без побочных эффектов и без обращений к БД.
   *
   * Любой отказ (формат, подпись, привязка к сообщению, окно времени) — это
   * `proof-invalid`: метод не подсказывает, что именно не сошлось.
   * @param input - сообщение и доказательство.
   * @returns внешний ключ при успехе.
   */
  verify(input: AltVerifyInput): Promise<AltVerifyResult>;
}
