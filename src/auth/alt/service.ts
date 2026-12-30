/**
 * Сервис альтернативного входа: выдача challenge и завершение проверки (§1.9).
 *
 * HTTP-слой (`routes.ts`) занимается только разбором запроса, лимитером и
 * cookie; вся логика — какой challenge можно выдать, что проверить и что записать
 * после проверки подписи — живёт здесь. Порядок проверок в `complete()` важен и
 * весь fail-closed: метод включён → challenge свежий и того же метода → nonce из
 * cookie → CSRF (для `link`) → подпись → потребление challenge → действие по
 * `purpose`. Любой отказ не раскрывает, что именно не сошлось.
 *
 * Почему `AuthProvider` не расширяется: его контракт одношаговый и требует
 * `userId` до аутентификации, а при входе по ключу личность определяется ключом
 * и шагов два (§1.7). Метод (`AltAuthMethod`) при этом не имеет права обращаться
 * к БД: все записи делает этот сервис.
 */

import {
  relayActorKey,
  type AdminErrorCode,
  type AdminService,
  type RegisterFromInviteAltRequest,
} from "../../admin/service.js";
import { randomToken, safeEqual } from "../../shared/crypto.js";
import type {
  AuditStore,
  AuthChallengePurpose,
  AuthChallengeRecord,
  AuthChallengeStore,
  AuthMethodStore,
  StoredUser,
  UserStore,
} from "../../store/index.js";
import { safeReturnTo } from "../redirect.js";
import type { IssuedSession, SessionScope, SessionService } from "../session.js";
import type { AltAuthRegistry } from "./registry.js";
import type { AltAuthMethod, AltChallengeMessage } from "./types.js";

/** TTL одноразового challenge — 5 минут; не настраивается намеренно (§8.3). */
export const CHALLENGE_TTL_MS = 300_000;

/** Длина одноразового nonce в байтах (base64url). */
const NONCE_BYTES = 24;

/** Длина идентификатора challenge в байтах. */
const CHALLENGE_ID_BYTES = 16;

/** Куда уходит администратор после входа по ключу без `returnTo` (§1.2). */
const ADMIN_UI_ROOT = "/__liveshare/admin-ui/";

/** Куда уходит браузер после активации приглашения ключом (§4.3). */
const PROFILE_WELCOME_URL = "/__liveshare/profile?welcome=1";

/**
 * Код отказа альтернативного входа.
 *
 * HTTP-статусы и тексты для пользователя — в словаре `ALT_AUTH_ERRORS`
 * (`routes.ts`): сервис про HTTP не знает, но коды общие, чтобы страница
 * показывала статический текст, а не собирала его из ответа.
 */
export type AltAuthErrorCode =
  | "method-unavailable"
  | "challenge-invalid"
  | "proof-invalid"
  | "not-linked"
  | "not-allowed"
  | "external-id-taken"
  | "invite-invalid"
  | "invalid-role"
  | "invalid-user-id"
  | "user-exists"
  | "sign-in-expired"
  | "forbidden"
  | "not-found";

/** Итог операции ALT-входа. */
export type AltAuthOutcome<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: AltAuthErrorCode };

function ok<T>(value: T): AltAuthOutcome<T> {
  return { ok: true, value };
}

function err<T>(error: AltAuthErrorCode): AltAuthOutcome<T> {
  return { ok: false, error };
}

/** Зависимости сервиса альтернативного входа. */
export interface AltAuthDeps {
  /** Реестр методов: `get` отдаёт только включённые в `RELAY_AUTH_METHODS`. */
  readonly registry: AltAuthRegistry;
  /** Пользователи: активность, `disabled`, capability и `find` по всей таблице. */
  readonly users: UserStore;
  readonly sessions: SessionService;
  readonly challenges: AuthChallengeStore;
  readonly authMethods: AuthMethodStore;
  readonly audit: AuditStore;
  /** Админ-сервис: проверка приглашения и активация его ключом (§3.4). */
  readonly admin: AdminService;
  /** `RELAY_ADMIN_UI_ENABLED`: вход по ключу в панель выключен вместе с ней (§1.2). */
  readonly adminUiEnabled: boolean;
  /** `RELAY_PUBLIC_URL`: адрес релея в подписываемом сообщении (`relay`-тег). */
  readonly publicUrl: string;
  readonly now: () => number;
}

/** Запрос на challenge (`POST /__liveshare/auth/:method/challenge`). */
export interface AltChallengeRequest {
  /** id метода из пути (`nostr`). */
  readonly method: string;
  /** Назначение: `login`, `link` или `register` (§1.9). */
  readonly purpose: string;
  /** `login`: область будущей сессии (`owner`/`viewer`/`admin`). */
  readonly scope?: string;
  /** `login`: куда вернуть браузер (уже проверенный `safeReturnTo`). */
  readonly returnTo?: string;
  /** `register`: токен приглашения из ссылки. */
  readonly inviteToken?: string;
  /** `link`: пользователь текущей сессии (резолвится маршрутом по cookie). */
  readonly userId?: string;
}

/** Выданный challenge: id для verify и сообщение, которое подписывает браузер. */
export interface IssuedChallenge {
  readonly challengeId: string;
  readonly method: string;
  /** Название метода: страница показывает его на кнопке/в подсказке. */
  readonly label: string;
  /** Сообщение для подписи: nonce, адрес релея и срок жизни. */
  readonly message: AltChallengeMessage;
}

/** Сессия, через которую пользователь пришёл привязывать ключ (`link`). */
export interface AltLinkSession {
  readonly scope: SessionScope;
  /** Токен из cookie: перепроверяется на шаге verify (§1.9). */
  readonly token: string;
}

/** Запрос на verify (`POST /__liveshare/auth/:method/verify`). */
export interface AltVerifyRequest {
  /** id метода из пути. */
  readonly method: string;
  readonly challengeId: string;
  /** Значение cookie `relay_auth_nonce`: сверяется с записью challenge. */
  readonly nonceCookie: string;
  /** Доказательство владения ключом (для `nostr` — подписанное событие). */
  readonly proof: unknown;
  /** `link`: сессия из cookie — перепроверяется и по CSRF. */
  readonly session?: AltLinkSession;
  /** `link`: CSRF-токен сессии из тела запроса. */
  readonly csrf?: string;
  /** `register`: отмеченные чекбоксы ролей формы §4.2. */
  readonly roles?: readonly string[];
  /** `register`: логин из формы (пусто — сгенерирует релей). */
  readonly login?: string;
  /** `register`: displayName из формы (пусто — равен логину). */
  readonly displayName?: string;
  /** `register`: токен приглашения (сверяется с выданным challenge). */
  readonly inviteToken?: string;
}

/** Итог успешного verify: что записано и куда вернуть браузер. */
export interface CompletedAltAuth {
  readonly purpose: AuthChallengePurpose;
  readonly method: string;
  readonly externalId: string;
  readonly userId: string;
  /** Выданная сессия: `login` — своя область, `register` — `viewer`. */
  readonly session?: { readonly scope: SessionScope; readonly issued: IssuedSession };
  /** Куда перейти браузеру: `returnTo` для `login`, профиль для `register`. */
  readonly redirect?: string;
}

/** Назначение challenge по белому списку (неизвестное значение — отказ). */
function parsePurpose(value: string): AuthChallengePurpose | undefined {
  return value === "login" || value === "link" || value === "register" ? value : undefined;
}

/** Область сессии по белому списку (неизвестное значение — undefined). */
function parseScope(value: string | undefined): SessionScope | undefined {
  return value === "owner" || value === "viewer" || value === "admin" ? value : undefined;
}

/**
 * Перевести ошибку `AdminService.registerFromInvite` в код ALT-входа.
 *
 * Детали наружу не отдаются: всё, что не про форму (негодное приглашение и
 * прочие неожиданности), — `invite-invalid`.
 * @param error - код ошибки админ-сервиса.
 * @returns код отказа ALT-входа.
 */
function mapRegistrationError(error: AdminErrorCode): AltAuthErrorCode {
  switch (error) {
    case "invalid-user-id":
      return "invalid-user-id";
    case "user-exists":
      return "user-exists";
    case "invalid-role":
      return "invalid-role";
    case "external-id-taken":
      return "external-id-taken";
    default:
      return "invite-invalid";
  }
}


/** Сервис альтернативного входа. */
export class AltAuthService {
  constructor(private readonly deps: AltAuthDeps) {}

  /**
   * Выдать одноразовый challenge (§1.9).
   *
   * `purpose` — единственный переключатель поведения: `login` требует `scope`
   * (для `admin` нужна включённая панель, иначе 404), `link` — пользователя
   * текущей сессии, `register` — живое приглашение (в запись попадает его
   * `inviteId`, сам токен в БД не хранится).
   * @param request - метод, назначение и параметры назначения.
   * @returns id challenge и сообщение для подписи, либо код отказа.
   */
  begin(request: AltChallengeRequest): AltAuthOutcome<IssuedChallenge> {
    const method = this.deps.registry.get(request.method);
    if (method === undefined) return err("method-unavailable");
    const purpose = parsePurpose(request.purpose);
    if (purpose === undefined) return err("challenge-invalid");
    const now = this.deps.now();

    let scope: SessionScope | undefined;
    let userId: string | undefined;
    let inviteId: string | undefined;

    if (purpose === "login") {
      scope = parseScope(request.scope);
      if (scope === undefined) return err("challenge-invalid");
      if (scope === "admin" && !this.deps.adminUiEnabled) return err("not-found");
    } else if (purpose === "link") {
      // Саму сессию проверил маршрут; здесь — пользователь, к которому она ведёт.
      if (request.userId === undefined) return err("sign-in-expired");
      const user = this.deps.users.get(request.userId);
      if (user === undefined || !this.userCanUseKeys(user)) return err("not-allowed");
      userId = user.userId;
    } else {
      const check = this.deps.admin.checkInvite(request.inviteToken ?? "");
      if (!check.ok) return err("invite-invalid");
      inviteId = check.value.inviteId;
    }

    const nonce = randomToken(NONCE_BYTES);
    const challengeId = randomToken(CHALLENGE_ID_BYTES);
    const expiresAt = now + CHALLENGE_TTL_MS;
    const returnTo = purpose === "login" ? request.returnTo : undefined;
    this.deps.challenges.create({
      challengeId,
      method: method.id,
      nonce,
      purpose,
      ...(scope === undefined ? {} : { scope }),
      ...(userId === undefined ? {} : { userId }),
      ...(inviteId === undefined ? {} : { inviteId }),
      ...(returnTo === undefined ? {} : { returnTo }),
      createdAt: now,
      expiresAt,
    });
    return ok({
      challengeId,
      method: method.id,
      label: method.label,
      message: { nonce, relayUrl: this.deps.publicUrl, issuedAt: now, expiresAt },
    });
  }

  /**
   * Завершить проверку challenge (§1.9).
   *
   * Порядок шагов важен и весь fail-closed: метод включён → challenge свежий и
   * того же метода → nonce из cookie совпадает с записью → CSRF сессии (`link`)
   * → подпись владения ключом → потребление challenge (для `register` — внутри
   * транзакции приглашения) → действие по назначению.
   * @param request - challenge, доказательство и пользовательские поля формы.
   * @returns итог (сессия, привязка или аккаунт) либо код отказа.
   */
  async complete(request: AltVerifyRequest): Promise<AltAuthOutcome<CompletedAltAuth>> {
    const now = this.deps.now();
    // 1. Метод включён в RELAY_AUTH_METHODS (выключение не ломает привязки, но
    //    вход по ним закрывает — fail-closed).
    const method = this.deps.registry.get(request.method);
    if (method === undefined) return err("method-unavailable");
    // 2. Challenge существует, не использован, не истёк и выдан этим методом.
    const challenge = this.deps.challenges.getById(request.challengeId);
    if (
      challenge === undefined ||
      challenge.consumedAt !== undefined ||
      challenge.expiresAt <= now ||
      challenge.method !== method.id
    ) {
      return err("challenge-invalid");
    }
    // 3. nonce из cookie сверяется с записью: чужой браузер verify не завершит.
    if (!safeEqual(request.nonceCookie, challenge.nonce)) return err("challenge-invalid");
    if (
      challenge.purpose === "login" &&
      challenge.scope === "admin" &&
      !this.deps.adminUiEnabled
    ) {
      return err("not-found");
    }
    // `link` дополнительно требует CSRF сессии — отдельная проверка, а не подмена
    // nonce; сессия могла истечь или смениться между challenge и verify.
    if (challenge.purpose === "link") {
      const session = request.session;
      if (session === undefined) return err("sign-in-expired");
      const record = this.deps.sessions.verify(session.token, session.scope, now);
      if (record === undefined || record.userId !== challenge.userId) {
        return err("sign-in-expired");
      }
      if (!this.deps.sessions.verifyCsrf(record, request.csrf ?? "")) {
        return err("forbidden");
      }
    }
    // 4. Подпись: метод занимается только форматом и криптографией.
    const verified = await method.verify({
      message: {
        nonce: challenge.nonce,
        relayUrl: this.deps.publicUrl,
        issuedAt: challenge.createdAt,
        expiresAt: challenge.expiresAt,
      },
      proof: request.proof,
    });
    if (!verified.ok) return err("proof-invalid");
    const externalId = verified.externalId;

    // 5–6. Потребление challenge и действие по назначению.
    if (challenge.purpose === "register") {
      return this.completeRegister(method, challenge, externalId, request, now);
    }
    if (!this.deps.challenges.markConsumed(challenge.challengeId, now)) {
      return err("challenge-invalid");
    }
    if (challenge.purpose === "link") {
      return this.completeLink(method, challenge, externalId, now);
    }
    return this.completeLogin(method, challenge, externalId, now);
  }


  /**
   * Вход по ключу: найти аккаунт по привязке и выдать сессию своей области.
   *
   * Ответ на «ключа нет», «аккаунт удалён», «`disabled`» и «`banned`» один и тот
   * же — `not-linked` (401): иначе вход по ключу стал бы оракулом «есть ли
   * аккаунт с таким ключом» (§9.1). Неподходящая роль даёт `not-allowed` (403).
   * @param method - включённый метод.
   * @param challenge - запись challenge (область и `returnTo`).
   * @param externalId - ключ из проверенной подписи.
   * @param now - текущее время.
   * @returns сессия и адрес возврата.
   */
  private completeLogin(
    method: AltAuthMethod,
    challenge: AuthChallengeRecord,
    externalId: string,
    now: number,
  ): AltAuthOutcome<CompletedAltAuth> {
    const scope = challenge.scope;
    if (scope === undefined) return err("challenge-invalid");
    const userId = this.deps.authMethods.findUserIdByExternalId(method.id, externalId);
    // Только активный аккаунт: мягко удалённый (`get`) и «ключа нет» дают один
    // и тот же `not-linked`, чтобы вход не стал оракулом (§9.1).
    const user = userId === undefined ? undefined : this.deps.users.get(userId);
    if (user === undefined || !this.userCanUseKeys(user)) return err("not-linked");
    const capabilities = this.deps.users.capabilitiesOf(user.userId);
    const allowed =
      scope === "owner"
        ? capabilities.canAuthorizeHost
        : scope === "viewer"
          ? capabilities.canView
          : capabilities.canAdmin;
    if (!allowed) return err("not-allowed");
    const issued = this.deps.sessions.issue(user.userId, scope, now);
    this.deps.authMethods.touchLastUsed(user.userId, method.id, externalId, now);
    this.recordAudit(
      "user.signin.alt",
      `user=${user.userId} method=${method.id} scope=${scope}`,
      relayActorKey(user),
    );
    const redirect =
      scope === "admin"
        ? (challenge.returnTo ?? ADMIN_UI_ROOT)
        : safeReturnTo(challenge.returnTo ?? "/");
    return ok({
      purpose: "login",
      method: method.id,
      externalId,
      userId: user.userId,
      session: { scope, issued },
      redirect,
    });
  }

  /**
   * Привязать ключ к профилю текущей сессии (`link`).
   *
   * Ключ, занятый другим аккаунтом, — `external-id-taken` (409); повторная
   * привязка того же ключа к тому же аккаунту идемпотентна (`'exists'`) и тоже
   * считается успехом.
   * @param method - включённый метод.
   * @param challenge - запись challenge (чей профиль).
   * @param externalId - ключ из проверенной подписи.
   * @param now - текущее время.
   * @returns итог привязки.
   */
  private completeLink(
    method: AltAuthMethod,
    challenge: AuthChallengeRecord,
    externalId: string,
    now: number,
  ): AltAuthOutcome<CompletedAltAuth> {
    const userId = challenge.userId;
    if (userId === undefined) return err("sign-in-expired");
    const user = this.deps.users.get(userId);
    if (user === undefined || !this.userCanUseKeys(user)) return err("not-allowed");
    const linked = this.deps.authMethods.link(userId, method.id, externalId, now);
    if (linked === "conflict") return err("external-id-taken");
    this.recordAudit(
      "user.auth.link",
      `user=${userId} method=${method.id} key=${method.formatExternalId(externalId)}`,
      relayActorKey(user),
    );
    return ok({ purpose: "link", method: method.id, externalId, userId });
  }


  /**
   * Активировать приглашение ключом (`register`, §3.4).
   *
   * Приглашение проверяется заново и сверяется с тем, на которое был выдан
   * challenge: подменить ссылку между шагами нельзя. Потребление challenge идёт
   * хуком внутри транзакции `invites.consume` (§1.9) — при откате не остаётся ни
   * приглашения, ни пользователя, ни отметки nonce.
   * @param method - включённый метод.
   * @param challenge - запись challenge (какое приглашение).
   * @param externalId - ключ из проверенной подписи.
   * @param request - пользовательские поля формы (роли, логин, имя).
   * @param now - текущее время.
   * @returns viewer-сессия нового аккаунта и переход в профиль.
   */
  private async completeRegister(
    method: AltAuthMethod,
    challenge: AuthChallengeRecord,
    externalId: string,
    request: AltVerifyRequest,
    now: number,
  ): Promise<AltAuthOutcome<CompletedAltAuth>> {
    if (challenge.inviteId === undefined) return err("invite-invalid");
    const inviteToken = request.inviteToken ?? "";
    const check = this.deps.admin.checkInvite(inviteToken);
    if (!check.ok || check.value.inviteId !== challenge.inviteId) {
      return err("invite-invalid");
    }

    let challengeLost = false;
    const input: RegisterFromInviteAltRequest = {
      alt: { method: method.id, externalId },
      roles: request.roles ?? [],
      login: request.login ?? "",
      displayName: request.displayName ?? "",
      onValid: () => {
        if (!this.deps.challenges.markConsumed(challenge.challengeId, now)) {
          challengeLost = true;
          throw new Error("challenge-consumed");
        }
      },
    };
    const outcome = await this.deps.admin.registerFromInvite(inviteToken, input);
    if (challengeLost) return err("challenge-invalid");
    if (!outcome.ok) return err(mapRegistrationError(outcome.error));

    const issued = this.deps.sessions.issue(outcome.value.userId, "viewer", now);
    return ok({
      purpose: "register",
      method: method.id,
      externalId,
      userId: outcome.value.userId,
      session: { scope: "viewer", issued },
      redirect: PROFILE_WELCOME_URL,
    });
  }

  /**
   * Может ли аккаунт пользоваться альтернативным входом.
   *
   * Отключённый и забаненный аккаунт не входит и не привязывает ключи: `banned`
   * подавляет все положительные capability, `disabled` даёт `{ banned: true }`.
   * @param user - активная строка пользователя.
   * @returns true, если вход по ключу и привязка разрешены.
   */
  private userCanUseKeys(user: StoredUser): boolean {
    if (user.disabled) return false;
    return !this.deps.users.capabilitiesOf(user.userId).banned;
  }

  /**
   * Записать событие ALT-входа в аудит (детали — без ключей и токенов).
   * @param event - имя события.
   * @param detail - детали (`user=… method=…`).
   * @param actorKey - ключ актора (`relay:<tenant>:<subjectId>`).
   */
  private recordAudit(event: string, detail: string, actorKey: string): void {
    this.deps.audit.record({
      at: this.deps.now(),
      event,
      actorKey,
      outcome: "ok",
      detail,
    });
  }
}

