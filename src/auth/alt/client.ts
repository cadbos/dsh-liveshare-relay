/**
 * Клиентская часть альтернативного входа (§1.9): статический inline-скрипт и
 * разметка блока «or sign in with …» для страниц входа, регистрации и профиля.
 *
 * Скрипт статический: значения (метод, назначение, адреса, CSRF, токен
 * приглашения) приходят только через `data-*` атрибуты контейнера `data-alt-auth`,
 * подстановок данных запроса в JS нет. Ответы сервера выводятся через
 * `textContent` (`innerHTML` с данными не используется), nonce не кладётся в
 * `localStorage`/`sessionStorage`, повторный `verify` при `challenge-invalid` не
 * отправляется — только новый challenge по клику. Обработчики навешиваются
 * `addEventListener`, а не инлайновыми `onclick`: при строгом CSP скрипту
 * понадобится только хеш (вне рамок плана, §13.3).
 */

import { escapeHtml } from "../../admin/ui/html.js";
import type { SessionScope } from "../session.js";
import { ALT_AUTH_ERRORS } from "./routes.js";
import type { AltAuthMethod } from "./types.js";

/**
 * Словарь текстов для клиента: те же строки, что в `ALT_AUTH_ERRORS`, но
 * собранные на сервере из статического словаря (не из ответа сервера).
 */
const CLIENT_TEXTS_JSON: string = JSON.stringify(
  Object.fromEntries(
    Object.entries(ALT_AUTH_ERRORS).map(([code, info]) => [code, info.message]),
  ),
).replace(/</gu, "\\u003c");

/** Назначение блока: вход, привязка ключа или активация приглашения. */
export type AltAuthPurpose = "login" | "link" | "register";

/** Параметры разметки блока альтернативного входа на странице. */
export interface AltAuthBlockOptions {
  /** Включённый метод из `AltAuthRegistry.list()`. */
  readonly method: AltAuthMethod;
  /** Назначение потока. */
  readonly purpose: AltAuthPurpose;
  /** `login`: область будущей сессии. */
  readonly scope?: SessionScope;
  /** `login`: куда вернуть браузер после входа. */
  readonly returnTo?: string;
  /** `register`: токен приглашения из ссылки. */
  readonly inviteToken?: string;
  /** `link`: CSRF-токен текущей сессии. */
  readonly csrf?: string;
  /** Текст кнопки; по умолчанию — по назначению («Sign in with …» и т.п.). */
  readonly buttonLabel?: string;
}

/** Текст кнопки по умолчанию (§1.9, §4.4, §6.4). */
function defaultButtonLabel(purpose: AltAuthPurpose, label: string): string {
  if (purpose === "register") return `Activate with ${label}`;
  if (purpose === "link") return `Link ${label}`;
  return `Sign in with ${label}`;
}

/**
 * Разметка блока «or … with <label>»: контейнер `data-alt-auth`, кнопка,
 * подсказка `clientHint` и область сообщения (`aria-live="polite"`).
 *
 * Скрипт в блок не входит: страница добавляет его один раз через
 * {@link renderAltAuthScript} — блоков на странице может быть несколько.
 * @param options - метод, назначение и параметры потока.
 * @returns HTML-фрагмент.
 */
export function renderAltAuthBlock(options: AltAuthBlockOptions): string {
  const method = options.method;
  const methodPath = encodeURIComponent(method.id);
  const attrs = [
    "class=\"alt-auth\"",
    "data-alt-auth",
    `data-method="${escapeHtml(method.id)}"`,
    `data-purpose="${escapeHtml(options.purpose)}"`,
    `data-challenge-url="/__liveshare/auth/${methodPath}/challenge"`,
    `data-verify-url="/__liveshare/auth/${methodPath}/verify"`,
    `data-client-hint="${escapeHtml(method.clientHint)}"`,
  ];
  if (options.scope !== undefined) {
    attrs.push(`data-scope="${escapeHtml(options.scope)}"`);
  }
  if (options.returnTo !== undefined) {
    attrs.push(`data-return-to="${escapeHtml(options.returnTo)}"`);
  }
  if (options.inviteToken !== undefined) {
    attrs.push(`data-invite-token="${escapeHtml(options.inviteToken)}"`);
  }
  if (options.csrf !== undefined) {
    attrs.push(`data-csrf="${escapeHtml(options.csrf)}"`);
  }
  const label = options.buttonLabel ?? defaultButtonLabel(options.purpose, method.label);
  const separator = options.purpose === "link" ? "" : "\n<p class=\"lede\">or</p>";
  return `${separator}
<div ${attrs.join(" ")}>
  <button type="button" class="secondary" data-alt-auth-button>${escapeHtml(label)}</button>
  <p class="lede">${escapeHtml(method.clientHint)}</p>
  <p class="error" data-alt-auth-message role="status" aria-live="polite"></p>
</div>`;
}

/**
 * Тег `<script>` с клиентским скриптом (один раз на страницу с блоками ALT-входа).
 * @returns HTML-фрагмент.
 */
export function renderAltAuthScript(): string {
  return `<script>${ALT_AUTH_CLIENT_SCRIPT}</script>`;
}

/**
 * Статический клиентский скрипт (§1.9).
 *
 * Единственная подстановка — статический словарь текстов ошибок; значений из
 * запроса и ответа в коде нет. Порядок шагов: проверка `window.nostr` → challenge
 * → подпись события `kind 22242` в расширении (NIP-07) → verify → переход.
 */
export const ALT_AUTH_CLIENT_SCRIPT = `(function () {
  var TEXTS = ${CLIENT_TEXTS_JSON};
  var GENERIC = "The request could not be completed";
  function attr(node, name) { return node.getAttribute(name) || ""; }
  function postJson(url, body) {
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (response) {
      return response.json().catch(function () { return null; }).then(function (data) {
        if (!response.ok) {
          var code = data && typeof data.error === "string" ? data.error : "";
          var failure = new Error(code || "request-failed");
          failure.code = code;
          throw failure;
        }
        return data || {};
      });
    });
  }
  function toHex(buffer) {
    var bytes = new Uint8Array(buffer);
    var out = "";
    for (var i = 0; i < bytes.length; i += 1) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }
  function eventId(event) {
    var payload = JSON.stringify([
      0,
      event.pubkey,
      event.created_at,
      event.kind,
      event.tags,
      event.content
    ]);
    return crypto.subtle
      .digest("SHA-256", new TextEncoder().encode(payload))
      .then(toHex);
  }
  function signChallenge(challenge) {
    var nostr = window.nostr;
    return Promise.resolve(nostr.getPublicKey()).then(function (pubkey) {
      var event = {
        kind: 22242,
        content: "",
        tags: [["relay", challenge.relay], ["challenge", challenge.nonce]],
        created_at: Math.floor(Date.now() / 1000),
        pubkey: String(pubkey).toLowerCase()
      };
      return eventId(event).then(function (id) {
        event.id = id;
        return nostr.signEvent(event);
      });
    });
  }
  function showMessage(container, text) {
    var node = container.querySelector("[data-alt-auth-message]");
    if (node) node.textContent = text;
  }
  function registerFields() {
    var roles = [];
    var boxes = document.querySelectorAll('input[name="roles"]');
    for (var i = 0; i < boxes.length; i += 1) {
      if (boxes[i].checked) roles.push(boxes[i].value);
    }
    var login = document.querySelector('input[name="login"]');
    var display = document.querySelector('input[name="displayName"]');
    return {
      roles: roles,
      login: login ? login.value : "",
      displayName: display ? display.value : ""
    };
  }
  function attach(container) {
    var button = container.querySelector("[data-alt-auth-button]");
    if (!button) return;
    var purpose = attr(container, "data-purpose");
    var method = attr(container, "data-method");
    var csrf = attr(container, "data-csrf");
    var inviteToken = attr(container, "data-invite-token");
    button.addEventListener("click", function () {
      showMessage(container, "");
      if (!window.nostr) {
        showMessage(container, attr(container, "data-client-hint"));
        return;
      }
      button.disabled = true;
      var challengeBody = { purpose: purpose };
      var scope = attr(container, "data-scope");
      if (scope) challengeBody.scope = scope;
      var returnTo = attr(container, "data-return-to");
      if (returnTo) challengeBody.returnTo = returnTo;
      if (inviteToken) challengeBody.inviteToken = inviteToken;
      if (csrf) challengeBody.csrf = csrf;
      var challengeId = "";
      postJson(attr(container, "data-challenge-url"), challengeBody)
        .then(function (challenge) {
          challengeId = challenge.challengeId;
          return signChallenge(challenge);
        })
        .then(function (proof) {
          var verifyBody = { challengeId: challengeId, proof: proof };
          if (csrf) verifyBody.csrf = csrf;
          if (purpose === "register") {
            if (inviteToken) verifyBody.inviteToken = inviteToken;
            var fields = registerFields();
            verifyBody.roles = fields.roles;
            verifyBody.login = fields.login;
            verifyBody.displayName = fields.displayName;
          }
          return postJson(attr(container, "data-verify-url"), verifyBody);
        })
        .then(function (result) {
          var next = result && typeof result.redirect === "string" ? result.redirect : "";
          if (!next && purpose === "link") {
            next = "/__liveshare/profile?linked=" + encodeURIComponent(method);
          }
          window.location.assign(next || "/");
        })
        .catch(function (failure) {
          var code = failure && failure.code ? failure.code : "";
          showMessage(container, TEXTS[code] || GENERIC);
          button.disabled = false;
        });
    });
  }
  var containers = document.querySelectorAll("[data-alt-auth]");
  for (var i = 0; i < containers.length; i += 1) attach(containers[i]);
})();`;

