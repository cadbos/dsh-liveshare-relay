/**
 * HTTP-поток альтернативного входа (§1.9): `POST /__liveshare/auth/:method/challenge`
 * и `POST /__liveshare/auth/:method/verify`.
 *
 * Слой тонкий: разбор JSON, лимитер по IP, cookie `relay_auth_nonce`, резолв
 * текущей сессии для `link` и выдача cookie сессии после успеха. Вся логика —
 * в `AltAuthService`. Ошибки отдаются кодом (`{ error: "<код>" }`), тексты для
 * пользователя — статический словарь {@link ALT_AUTH_ERRORS}: один и тот же в
 * клиентском скрипте (`client.ts`), поэтому текст не собирается из данных ответа.
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import {
  BodyTooLargeError,
  clientIp,
  isSecureRequest,
  readJson,
  sendJson,
  sendText,
} from "../../http/index.js";
import type { UserStore } from "../../store/index.js";
import type { RateLimiter } from "../rate-limit.js";
import { safeReturnTo } from "../redirect.js";
import {
  COOKIE_NAMES,
  buildSetCookie,
  readCookie,
  type SessionScope,
  type SessionService,
} from "../session.js";
import { CHALLENGE_TTL_MS, type AltAuthErrorCode, type AltAuthService } from "./service.js";

/** Cookie с nonce выданного challenge: привязан к пути `/__liveshare/auth`. */
export const AUTH_NONCE_COOKIE = "relay_auth_nonce";

/** Путь, на который выставляется cookie nonce. */
export const AUTH_NONCE_COOKIE_PATH = "/__liveshare/auth";

/** Маршрут challenge/verify: `/__liveshare/auth/<method>/<challenge|verify>`. */
const ALT_AUTH_PATH = /^\/__liveshare\/auth\/([^/]+)\/(challenge|verify)$/u;

/**
 * Квота выдачи challenge на IP за окно (§1.9).
 *
 * `challenge` анонимный и пишет строку в `auth_challenges`, поэтому у него
 * отдельный счётчик: перебор пароля и неудачные подписи его не расходуют, а
 * флуд запросами challenge не растянет таблицу.
 */
export const CHALLENGE_RATE_LIMIT_MAX = 60;

/** Окно квоты challenge: одна минута. */
export const CHALLENGE_RATE_LIMIT_WINDOW_MS = 60_000;

/** Код отказа, который умеет вернуть HTTP-слой (включая лимитер). */
export type AltAuthErrorKey = AltAuthErrorCode | "rate-limited";

/** Описание отказа: HTTP-статус и статический текст для пользователя. */
export interface AltAuthErrorInfo {
  readonly status: number;
  readonly message: string;
}

/**
 * Словарь отказов ALT-входа (§1.9).
 *
 * Те же строки продублированы в клиентском скрипте (`client.ts`): страница
 * показывает текст по коду, не доверяя тексту из ответа.
 */
export const ALT_AUTH_ERRORS: Readonly<Record<AltAuthErrorKey, AltAuthErrorInfo>> = {
  "method-unavailable": {
    status: 409,
    message: "This sign-in method is not enabled on this relay",
  },
  "challenge-invalid": { status: 400, message: "Sign-in request expired, try again" },
  "proof-invalid": { status: 401, message: "Signature was rejected" },
  "not-linked": { status: 401, message: "This key is not linked to an account" },
  "not-allowed": { status: 403, message: "This account cannot sign in here" },
  "external-id-taken": {
    status: 409,
    message: "This key is already linked to another account",
  },
  "invite-invalid": { status: 400, message: "Invitation not found or expired" },
  "invalid-role": { status: 400, message: "Choose at least one role" },
  "invalid-user-id": {
    status: 400,
    message: "Use 1–64 letters, digits, `.`, `-` or `_`, starting with a letter or digit",
  },
  "user-exists": { status: 409, message: "That username is already taken" },
  "rate-limited": { status: 429, message: "Too many attempts, try again later" },
  "sign-in-expired": { status: 401, message: "Sign in again to link a key" },
  forbidden: { status: 403, message: "The request was rejected" },
  "not-found": { status: 404, message: "Not found" },
};

/** Зависимости маршрутов ALT-входа. */
export interface AltAuthRouteDeps {
  readonly service: AltAuthService;
  readonly sessions: SessionService;
  readonly users: UserStore;
  readonly limiter: RateLimiter;
  /** Квота выдачи challenge: ограничивает запись в `auth_challenges`. */
  readonly challengeLimiter: RateLimiter;
  readonly trustProxy: boolean;
  readonly publicUrl: string;
  readonly maxBodyBytes: number;
  readonly now: () => number;
}

/** Текущая сессия пользователя: область и токен из её cookie. */
interface CurrentSession {
  readonly scope: SessionScope;
  readonly token: string;
  readonly userId: string;
}

/**
 * Найти валидную сессию любого из трёх типов (§6.1): admin → owner → viewer.
 *
 * Нужна только для `link`: привязывать ключ может любой вошедший пользователь,
 * чья сессия жива и чей аккаунт не отключён и не забанен.
 * @param req - запрос (cookie).
 * @param deps - зависимости маршрута.
 * @returns сессия или undefined.
 */
function resolveCurrentSession(
  req: IncomingMessage,
  deps: AltAuthRouteDeps,
): CurrentSession | undefined {
  const now = deps.now();
  for (const scope of ["admin", "owner", "viewer"] as const) {
    const token = readCookie(req.headers.cookie, COOKIE_NAMES[scope]);
    if (token === "") continue;
    const record = deps.sessions.verify(token, scope, now);
    if (record === undefined) continue;
    const user = deps.users.get(record.userId);
    if (user === undefined || user.disabled) continue;
    if (deps.users.capabilitiesOf(user.userId).banned) continue;
    return { scope, token, userId: user.userId };
  }
  return undefined;
}

/** Ответ-отказ: код и статус из словаря (текст — на клиенте). */
function sendAltError(res: ServerResponse, code: AltAuthErrorKey): void {
  sendJson(res, ALT_AUTH_ERRORS[code].status, { error: code });
}

/** Строковое поле тела запроса; всё остальное — пустая строка. */
function stringField(body: Record<string, unknown>, name: string): string {
  const value = body[name];
  return typeof value === "string" ? value : "";
}

/**
 * Обработать `POST /__liveshare/auth/:method/challenge|verify` (§1.9).
 *
 * Вызывается из `handleRequest` после админ-контура и до owner/viewer-веток:
 * префикс `/__liveshare/auth/` не пересекается с существующими маршрутами
 * (`/__liveshare/auth/start` не подходит под шаблон и обрабатывается дальше).
 * @param req - запрос.
 * @param res - ответ.
 * @param url - разобранный URL.
 * @param deps - зависимости.
 * @returns `true`, если маршрут обработан.
 */
export async function routeAltAuth(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: AltAuthRouteDeps,
): Promise<boolean> {
  const match = ALT_AUTH_PATH.exec(url.pathname);
  if (match === null) return false;
  const methodId = match[1] ?? "";
  if (req.method !== "POST") {
    res.setHeader("allow", "POST");
    sendText(res, 405, "method not allowed");
    return true;
  }
  const ip = clientIp(req, deps.trustProxy);
  const now = deps.now();
  if (deps.limiter.isBlocked(ip, now)) {
    res.setHeader(
      "retry-after",
      String(Math.ceil(deps.limiter.retryAfterMs(ip, now) / 1000)),
    );
    sendAltError(res, "rate-limited");
    return true;
  }
  if (match[2] === "challenge") {
    // Своя квота: `challenge` анонимный, а каждый успешный запрос добавляет
    // строку в `auth_challenges`. Считается каждый запрос, включая отклонённые.
    if (deps.challengeLimiter.isBlocked(ip, now)) {
      res.setHeader(
        "retry-after",
        String(Math.ceil(deps.challengeLimiter.retryAfterMs(ip, now) / 1000)),
      );
      sendAltError(res, "rate-limited");
      return true;
    }
    deps.challengeLimiter.recordFailure(ip, now);
  }

  let body: Record<string, unknown>;
  try {
    const parsed = await readJson(req, deps.maxBodyBytes);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      sendAltError(res, "challenge-invalid");
      return true;
    }
    body = parsed as Record<string, unknown>;
  } catch (error) {
    if (error instanceof BodyTooLargeError) {
      sendText(res, 413, "request body too large");
      return true;
    }
    sendAltError(res, "challenge-invalid");
    return true;
  }

  if (match[2] === "challenge") {
    handleChallenge(req, res, deps, methodId, body);
    return true;
  }
  await handleVerify(req, res, deps, methodId, body, ip, now);
  return true;
}

/**
 * `challenge`: выдать nonce, запомнить его в cookie и вернуть сообщение для подписи.
 * @param req - запрос (cookie сессии для `link`).
 * @param res - ответ.
 * @param deps - зависимости.
 * @param methodId - id метода из пути.
 * @param body - тело запроса.
 */
function handleChallenge(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AltAuthRouteDeps,
  methodId: string,
  body: Record<string, unknown>,
): void {
  const purpose = stringField(body, "purpose");
  // Для `link` пользователь берётся из сессии, а не из тела запроса: иначе
  // привязать ключ можно было бы к чужому профилю.
  let userId: string | undefined;
  if (purpose === "link") {
    const session = resolveCurrentSession(req, deps);
    if (session === undefined) {
      sendAltError(res, "sign-in-expired");
      return;
    }
    userId = session.userId;
  }
  const scope = stringField(body, "scope");
  const rawReturnTo = stringField(body, "returnTo");
  const inviteToken = stringField(body, "inviteToken");
  const outcome = deps.service.begin({
    method: methodId,
    purpose,
    ...(scope === "" ? {} : { scope }),
    ...(rawReturnTo === "" ? {} : { returnTo: safeReturnTo(rawReturnTo) }),
    ...(inviteToken === "" ? {} : { inviteToken }),
    ...(userId === undefined ? {} : { userId }),
  });
  if (!outcome.ok) {
    sendAltError(res, outcome.error);
    return;
  }
  const value = outcome.value;
  res.setHeader(
    "set-cookie",
    buildSetCookie(AUTH_NONCE_COOKIE, value.message.nonce, {
      maxAgeSeconds: Math.floor(CHALLENGE_TTL_MS / 1000),
      secure: isSecureRequest(req, deps.trustProxy, deps.publicUrl),
      path: AUTH_NONCE_COOKIE_PATH,
    }),
  );
  sendJson(res, 200, {
    challengeId: value.challengeId,
    method: value.method,
    label: value.label,
    nonce: value.message.nonce,
    relay: value.message.relayUrl,
    issuedAt: value.message.issuedAt,
    expiresAt: value.message.expiresAt,
  });
}


/**
 * `verify`: завершить поток, выдать сессию (кроме `link`) и вернуть итог.
 *
 * Неудачная подпись записывается в тот же лимитер, что и перебор пароля
 * (`RELAY_LOGIN_MAX_ATTEMPTS`/`WINDOW`, §9.1); успех его очищает.
 * @param req - запрос (cookie nonce и, для `link`, cookie сессии).
 * @param res - ответ.
 * @param deps - зависимости.
 * @param methodId - id метода из пути.
 * @param body - тело запроса.
 * @param ip - IP клиента (лимитер).
 * @param now - текущее время.
 */
async function handleVerify(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AltAuthRouteDeps,
  methodId: string,
  body: Record<string, unknown>,
  ip: string,
  now: number,
): Promise<void> {
  const nonceCookie = readCookie(req.headers.cookie, AUTH_NONCE_COOKIE);
  // Сессия передаётся всегда, но использует её только `link`: для `login` и
  // `register` она не нужна, а её отсутствие — не ошибка.
  const session = resolveCurrentSession(req, deps);
  const rawRoles = body["roles"];
  const roles = Array.isArray(rawRoles)
    ? rawRoles.filter((role): role is string => typeof role === "string")
    : [];
  const csrf = stringField(body, "csrf");
  const outcome = await deps.service.complete({
    method: methodId,
    challengeId: stringField(body, "challengeId"),
    nonceCookie,
    proof: body["proof"],
    ...(session === undefined
      ? {}
      : { session: { scope: session.scope, token: session.token } }),
    ...(csrf === "" ? {} : { csrf }),
    roles,
    login: stringField(body, "login"),
    displayName: stringField(body, "displayName"),
    inviteToken: stringField(body, "inviteToken"),
  });
  if (!outcome.ok) {
    if (outcome.error === "proof-invalid") {
      deps.limiter.recordFailure(ip, now);
    }
    sendAltError(res, outcome.error);
    return;
  }
  deps.limiter.recordSuccess(ip);
  const value = outcome.value;
  const payload: Record<string, unknown> = { ok: true };
  // `register` не раскрывает ключ в ответе: странице достаточно адреса перехода.
  if (value.purpose !== "register") {
    payload["method"] = value.method;
    payload["externalId"] = value.externalId;
  }
  if (value.session !== undefined) {
    const issued = value.session.issued;
    res.setHeader(
      "set-cookie",
      buildSetCookie(COOKIE_NAMES[value.session.scope], issued.token, {
        maxAgeSeconds: Math.max(0, Math.floor((issued.expiresAt - deps.now()) / 1000)),
        secure: isSecureRequest(req, deps.trustProxy, deps.publicUrl),
      }),
    );
  }
  if (value.redirect !== undefined) payload["redirect"] = value.redirect;
  sendJson(res, 200, payload);
}

