/**
 * Рендер страниц админ-панели: вход, список пользователей, приглашения,
 * карточка пользователя, аудит и страницы отказа (§7.2).
 *
 * Только серверный HTML: без фреймворков и внешних ресурсов (§7.5). Все
 * динамические значения проходят через `escapeHtml`; единственный скрипт —
 * статическая копировалка ссылки приглашения (§7.1).
 */

import { isValidIdentifier, isValidSubjectId } from "../identifiers.js";
import type { InviteStatus } from "../invites.js";
import type { AdminErrorCode, AuthMethodsView, InviteView } from "../service.js";
import { MIN_PASSWORD_LENGTH } from "../service.js";
import type { AltAuthMethod } from "../../auth/alt/types.js";
import { renderAltAuthBlock, renderAltAuthScript } from "../../auth/alt/client.js";
import type { UserRole } from "../../auth/roles.js";
import { toIsoString } from "../../shared/crypto.js";
import type { StoredUser } from "../../store/index.js";
import { renderDshSetupInstructions } from "../dsh-setup.js";
import {
  escapeHtml,
  layout,
  renderBadge,
  renderCheckbox,
  renderDocument,
  renderError,
  renderNav,
  renderNotice,
  renderTable,
  type NavLink,
} from "./html.js";

/** Корень панели (со слэшем) — список пользователей. */
export const ADMIN_UI_ROOT = "/__liveshare/admin-ui/";

/** Страница входа администратора. */
export const ADMIN_UI_LOGIN = "/__liveshare/admin-ui/login";

/** Выход из панели. */
export const ADMIN_UI_LOGOUT = "/__liveshare/admin-ui/logout";

/** Предел длины displayName — та же граница, что в сервисе. */
const MAX_DISPLAY_NAME_LENGTH = 120;

/**
 * Человекочитаемый текст ошибки `AdminService` для форм панели (§7.4).
 * @param code - код ошибки сервиса.
 * @returns текст для пользователя (в JSON-API поле `error` остаётся кодом).
 */
export function errorMessage(code: AdminErrorCode): string {
  switch (code) {
    case "invalid-user-id":
      return "Use 1–64 letters, digits, `.`, `-` or `_`, starting with a letter or digit.";
    case "invalid-subject-id":
      return "Subject id must be 1–64 letters, digits, `.`, `-` or `_`, starting with a letter or digit.";
    case "invalid-password":
      return `Password must be at least ${String(MIN_PASSWORD_LENGTH)} characters.`;
    case "invalid-role":
      return "Choose at least one role.";
    case "invalid-ttl":
      return "Invite lifetime must be between 1 and 365 days.";
    case "user-exists":
      return "That username is already taken.";
    case "subject-exists":
      return "That subject id is already used by another account.";
    case "user-not-found":
      return "This user does not exist.";
    case "last-owner":
      return "This is the last account that can authorize a Harness host — promote another owner first.";
    case "last-admin":
      return "This is the last administrator account — grant `admin` to another account first.";
    case "share-not-found":
      return "This share does not exist.";
    case "invalid-policy":
      return "Unknown share policy.";
    case "invite-invalid":
      return "This invitation is not valid any more.";
    case "invite-not-found":
      return "This invitation does not exist.";
    case "public-url-not-configured":
      return "Set RELAY_PUBLIC_URL to issue invite links";
    case "external-id-taken":
      return "This key is already linked to another account.";
    case "invalid-external-id":
      return "That does not look like a valid public key.";
    case "auth-method-not-found":
      return "This key is not linked to the account.";
    case "last-credential":
      return "Add a password or another key before unlinking the last one.";
    case "method-unavailable":
      return "This sign-in method is not available on this relay.";
  }
}

/**
 * Страница 404 панели.
 * @param message - пояснение (по умолчанию — общее).
 * @returns HTML.
 */
export function renderNotFoundPage(message = "Page not found."): string {
  return renderDocument({
    title: "Not found",
    body: `<main>
<h1>Not found</h1>
<p class="lede">${escapeHtml(message)}</p>
<p><a href="${ADMIN_UI_ROOT}">Back to users</a></p>
</main>`,
  });
}

/**
 * Страница 403 для валидной admin-сессии без прав администратора (§1.2).
 *
 * Показывается и при бане/отключении: сессия и cookie к этому моменту уже
 * очищены гардом.
 * @returns HTML.
 */
export function renderAccessDenied(): string {
  return renderDocument({
    title: "Access denied",
    body: `<main>
<h1>Access denied — administrator privileges are required</h1>
<p class="lede">This account cannot open the admin panel.</p>
<p><a href="/__liveshare/profile">Go to your profile</a></p>
</main>`,
  });
}

/**
 * Страница 403 для формы без валидного CSRF-токена (§9).
 * @returns HTML.
 */
export function renderForbiddenPage(): string {
  return renderDocument({
    title: "Forbidden",
    body: `<main>
<h1>Forbidden</h1>
<p class="lede">The security token of this form is missing or stale. Reload the page and try again.</p>
</main>`,
  });
}

/**
 * Страница входа администратора (§7.2).
 *
 * Если включён альтернативный метод, под формой пароля появляется разделитель
 * `or` и кнопка **Sign in with …** (`data-purpose="login"`, `data-scope="admin"`,
 * §1.9): не-админ после подписи получает `not-allowed`, admin-сессия не выдаётся.
 * @param options - текст ошибки, проверенный `returnTo` и включённые методы.
 * @returns HTML.
 */
export function renderAdminLoginPage(options: {
  readonly error?: string;
  readonly returnTo: string;
  readonly altMethods?: readonly AltAuthMethod[];
}): string {
  const altMethods = options.altMethods ?? [];
  const altBlocks = altMethods
    .map((method) =>
      renderAltAuthBlock({
        method,
        purpose: "login",
        scope: "admin",
        returnTo: options.returnTo,
      }),
    )
    .join("\n");
  const altScript = altMethods.length === 0 ? "" : renderAltAuthScript();
  return renderDocument({
    title: "Sign in to the admin panel",
    body: `<main>
<h1>Sign in to the admin panel</h1>
${renderError(options.error)}
<form method="post" action="${ADMIN_UI_LOGIN}">
  <input type="hidden" name="returnTo" value="${escapeHtml(options.returnTo)}">
  <label for="user">User</label>
  <input id="user" name="user" autocomplete="username" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>${altBlocks}
<footer>
  <p class="lede"><a href="/__liveshare/viewer-login">Viewer sign in</a> · <a href="/__liveshare/owner-login">Owner sign in</a> · <a href="/__liveshare/profile">Profile</a></p>
</footer>
${altScript}
</main>`,
  });
}

/** Раздел панели для подсветки в навигации. */
type PanelSection = "users" | "invites" | "audit";

/**
 * Навигация панели: ссылки разделов и форма выхода.
 * @param section - текущий раздел.
 * @param csrf - CSRF-токен admin-сессии.
 * @returns HTML.
 */
function panelNav(section: PanelSection, csrf: string): string {
  const links: NavLink[] = [
    { href: ADMIN_UI_ROOT, label: "Users", active: section === "users" },
    {
      href: `${ADMIN_UI_ROOT}invitations`,
      label: "Invitations",
      active: section === "invites",
    },
    // «Create invite link» ведёт прямо к форме выпуска в том же разделе (§7.2).
    { href: `${ADMIN_UI_ROOT}invitations#new`, label: "Create invite link" },
    {
      href: `${ADMIN_UI_ROOT}audit`,
      label: "Audit",
      active: section === "audit",
    },
    { href: "/__liveshare/profile", label: "Profile" },
  ];
  const logout = `<form method="post" action="${ADMIN_UI_LOGOUT}" class="inline"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}"><button class="secondary" type="submit">Sign out</button></form>`;
  return renderNav(links, logout);
}

/**
 * Ссылка на карточку пользователя.
 * @param userId - логин.
 * @returns относительный путь (id кодируется для URL).
 */
export function userCardHref(userId: string): string {
  return `${ADMIN_UI_ROOT}users/${encodeURIComponent(userId)}`;
}

/**
 * Бейджи ролей пользователя.
 * @param roles - роли.
 * @returns HTML.
 */
export function roleBadges(roles: readonly UserRole[]): string {
  return roles
    .map((role) =>
      role === "watch-only"
        ? renderBadge("watch-only (deprecated)", "muted")
        : renderBadge(role, "plain"),
    )
    .join("");
}

/** Способы входа для бейджей статуса (пароль и привязки ключей). */
export interface CredentialsBadges {
  /** Есть ли пароль (`users.password_hash IS NOT NULL`). */
  readonly password: boolean;
  readonly methods: readonly { readonly method: string }[];
}

/**
 * Бейджи статуса пользователя (§7.2).
 * @param user - пользователь.
 * @param deleted - строка со вкладки Deleted.
 * @param credentials - способы входа: пароль и привязки ключей.
 * @returns HTML.
 */
export function userStatusBadges(
  user: StoredUser,
  deleted: boolean,
  credentials: CredentialsBadges = {
    password: user.passwordHash !== undefined,
    methods: [],
  },
): string {
  const badges: string[] = [];
  if (deleted) badges.push(renderBadge("deleted", "muted"));
  if (user.disabled) badges.push(renderBadge("disabled", "warn"));
  if (user.roles.includes("banned")) badges.push(renderBadge("banned", "danger"));
  // «Ожидает активации»: нет ни пароля, ни привязанного ключа (§1.7).
  if (!credentials.password && credentials.methods.length === 0) {
    badges.push(renderBadge("pending activation", "warn"));
  }
  // Привязки показываются бейджем метода (`nostr`) — видно, чем ещё входит аккаунт.
  for (const method of new Set(credentials.methods.map((item) => item.method))) {
    badges.push(renderBadge(method, "ok"));
  }
  if (!isValidIdentifier(user.userId) || !isValidSubjectId(user.subjectId)) {
    badges.push(renderBadge("non-standard identifier", "muted"));
  }
  return badges.join("");
}

/**
 * Страница списка пользователей (§7.2): вкладки Active/Deleted, поиск, таблица.
 * @param options - пользователи (уже отфильтрованные), вкладка, строка поиска, CSRF.
 * @returns HTML.
 */
export function renderUsersPage(options: {
  readonly users: readonly StoredUser[];
  readonly tab: "active" | "deleted";
  readonly query: string;
  readonly csrf: string;
  /**
   * Способы входа пользователя: нужны для бейджей `pending activation` и методов
   * (§7.2). Без функции считаются только по строке пользователя (пароль).
   */
  readonly credentialsOf?: (userId: string) => CredentialsBadges;
}): string {
  const deleted = options.tab === "deleted";
  const credentialsOf =
    options.credentialsOf ??
    ((userId: string): CredentialsBadges => {
      const user = options.users.find((item) => item.userId === userId);
      return { password: user?.passwordHash !== undefined, methods: [] };
    });
  const tabHref = (tab: "active" | "deleted"): string => {
    const params = new URLSearchParams();
    if (tab === "deleted") params.set("tab", "deleted");
    if (options.query !== "") params.set("q", options.query);
    const qs = params.toString();
    return qs === "" ? ADMIN_UI_ROOT : `${ADMIN_UI_ROOT}?${qs}`;
  };
  const tabLink = (tab: "active" | "deleted", label: string): string =>
    `<a href="${escapeHtml(tabHref(tab))}"${tab === options.tab ? ' class="active"' : ""}>${escapeHtml(label)}</a>`;
  const rows = options.users.map((user) => [
    `<a href="${escapeHtml(userCardHref(user.userId))}">${escapeHtml(user.userId)}</a>`,
    escapeHtml(user.displayName),
    roleBadges(user.roles),
    userStatusBadges(user, deleted, credentialsOf(user.userId)),
    escapeHtml(toIsoString(user.createdAt)),
  ]);
  const tabs = `<div class="tabs">${tabLink("active", "Active")}${tabLink("deleted", "Deleted")}</div>`;
  const search = `<form method="get" action="${ADMIN_UI_ROOT}">
  ${deleted ? '<input type="hidden" name="tab" value="deleted">' : ""}
  <label for="q">Search (login, subject id or display name)</label>
  <input id="q" name="q" value="${escapeHtml(options.query)}">
  <button class="secondary" type="submit">Search</button>
</form>`;
  return layout({
    title: "Users — admin panel",
    nav: panelNav("users", options.csrf),
    body: `<h1>Users</h1>
<p class="lede">Accounts are created by invitation only: issue an invite link and the recipient chooses their own login, password and roles.</p>
${tabs}
${search}
${renderTable({
  head: ["Login", "Display name", "Roles", "Status", "Created"],
  rows,
  empty: deleted ? "No deleted users." : "No users.",
})}`,
  });
}

/** Вкладки приглашений в порядке показа (§7.2). */
export const INVITE_TABS: readonly InviteStatus[] = [
  "pending",
  "used",
  "revoked",
  "expired",
];

/**
 * Статический скрипт копирования ссылки приглашения (§7.1, §7.5).
 *
 * Никаких подстановок: кнопка помечена `data-copy-target` с id `<textarea>`,
 * значение берётся из DOM. Единственный скрипт панели.
 */
const COPY_SCRIPT = `<script>
document.addEventListener("click", function (event) {
  var button = event.target instanceof Element ? event.target.closest("[data-copy-target]") : null;
  if (!button) return;
  var source = document.getElementById(button.getAttribute("data-copy-target") || "");
  if (!source) return;
  source.select();
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(source.value);
  } else {
    document.execCommand("copy");
  }
});
</script>`;

/**
 * Страница приглашений (§7.2): форма выпуска и таблица со вкладками статуса.
 * @param options - приглашения вкладки, вкладка, CSRF, ошибка формы и введённый срок.
 * @returns HTML.
 */
export function renderInvitationsPage(options: {
  readonly invites: readonly InviteView[];
  readonly tab: InviteStatus;
  readonly csrf: string;
  readonly error?: string;
  readonly ttlDaysValue?: string;
}): string {
  const tabLink = (tab: InviteStatus): string => {
    const href = `${ADMIN_UI_ROOT}invitations?tab=${tab}`;
    return `<a href="${escapeHtml(href)}"${tab === options.tab ? ' class="active"' : ""}>${escapeHtml(tab)}</a>`;
  };
  const rows = options.invites.map((invite) => {
    const revoke =
      invite.status === "pending"
        ? `<form method="post" action="${escapeHtml(`${ADMIN_UI_ROOT}invitations/${encodeURIComponent(invite.inviteId)}/revoke`)}" class="inline"><input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}"><button class="secondary" type="submit">Revoke</button></form>`
        : "";
    return [
      `<code>${escapeHtml(invite.inviteId)}</code>`,
      escapeHtml(toIsoString(invite.createdAt)),
      escapeHtml(toIsoString(invite.expiresAt)),
      escapeHtml(invite.status),
      escapeHtml(invite.usedBy ?? "-"),
      revoke,
    ];
  });
  return layout({
    title: "Invitations — admin panel",
    nav: panelNav("invites", options.csrf),
    body: `<h1>Invitations</h1>
<section id="new">
<h2>Create invite link</h2>
${renderError(options.error)}
<form method="post" action="${ADMIN_UI_ROOT}invitations">
  <input type="hidden" name="csrf" value="${escapeHtml(options.csrf)}">
  <label for="ttlDays">Valid for (days)</label>
  <input id="ttlDays" name="ttlDays" inputmode="numeric" value="${escapeHtml(options.ttlDaysValue ?? "")}" placeholder="leave empty for the relay default">
  <button type="submit">Create invite link</button>
</form>
<p class="lede">An invite only opens the registration page: the recipient chooses their own login, password and roles there. Tokens are stored as hashes and shown once.</p>
</section>
<section id="list">
<h2>All invitations</h2>
<div class="tabs">${INVITE_TABS.map(tabLink).join("")}</div>
${renderTable({
  head: ["Invite", "Created", "Expires", "Status", "Used by", ""],
  rows,
  empty: `No ${options.tab} invitations.`,
})}
</section>`,
  });
}

/**
 * Страница результата выпуска приглашения (§7.1, §7.2): ссылка показывается один раз.
 * @param options - ссылка с токеном и срок действия.
 * @returns HTML.
 */
export function renderInviteCreatedPage(options: {
  readonly url: string;
  readonly expiresAt: number;
  readonly csrf: string;
}): string {
  return layout({
    title: "Invite link created — admin panel",
    nav: panelNav("invites", options.csrf),
    body: `<h1>Invite link created</h1>
<p class="notice">This link is shown only once. Send it to the person you are inviting.</p>
<p class="lede">They will choose their own login, password and roles on the registration page. The link expires ${escapeHtml(toIsoString(options.expiresAt))}.</p>
<label for="invite-link">Invite link</label>
<input id="invite-link" type="text" readonly value="${escapeHtml(options.url)}">
<label for="invite-link-text">Link text (to copy)</label>
<textarea id="invite-link-text" rows="2" readonly>${escapeHtml(options.url)}</textarea>
<button type="button" class="secondary" data-copy-target="invite-link-text">Copy</button>
<p><a href="${ADMIN_UI_ROOT}invitations">Back to invitations</a></p>
${COPY_SCRIPT}`,
  });
}

/** Роли, которые панель показывает чекбоксами на карточке (§7.2). */
const PANEL_ROLES: readonly UserRole[] = ["owner", "viewer", "admin", "banned"];

/** Подписи ролей в форме карточки. */
const ROLE_LABELS: Readonly<Record<UserRole, string>> = {
  owner: "Owner — sign in to a Harness host and share sessions",
  viewer: "Viewer — watch shares",
  "watch-only": "watch-only (deprecated)",
  banned: "Banned — block sign-in",
  admin: "Admin — access this panel",
};

/** Секции карточки, к которым относится ошибка формы. */
export type UserCardAction =
  | "profile"
  | "password"
  | "roles"
  | "delete"
  | "state"
  | "auth-methods";

/** Опции карточки пользователя. */
export interface UserCardPageOptions {
  readonly user: StoredUser;
  readonly csrf: string;
  readonly publicUrl: string;
  /** Ошибка конкретной формы: карточка перерисовывается с сообщением. */
  readonly error?: { readonly action: UserCardAction; readonly message: string };
  /** Значение displayName при ошибке формы профиля. */
  readonly displayName?: string;
  /** Отмеченные роли при ошибке формы ролей. */
  readonly roles?: readonly UserRole[];
  /** Способы входа аккаунта: пароль и привязки ключей (§7.2, §7.6). */
  readonly credentials?: AuthMethodsView;
  /** Методы, известные сборке: подписи и `npub1…` даже у выключенного метода. */
  readonly altMethods?: readonly AltAuthMethod[];
  /** Включённые методы (`RELAY_AUTH_METHODS`): из них собирается форма Link key. */
  readonly enabledAltMethods?: readonly AltAuthMethod[];
}

/**
 * Карточка пользователя (§7.2): роли, профиль, состояние, пароль, удаление,
 * блок «Connect your DSH» и ссылка на аудит.
 *
 * Для удалённого аккаунта страница только для чтения: формы ролей, профиля и
 * пароля не рендерятся, остаётся кнопка **Restore**.
 * @param options - пользователь, CSRF, публичный URL и сохранённые значения форм.
 * @returns HTML.
 */
export function renderUserCardPage(options: UserCardPageOptions): string {
  const { user, csrf } = options;
  const deleted = user.deletedAt !== undefined;
  const base = userCardHref(user.userId);
  const credentials: AuthMethodsView = options.credentials ?? {
    password: user.passwordHash !== undefined,
    methods: [],
  };
  const altMethods = options.altMethods ?? [];
  const enabledAltMethods = options.enabledAltMethods ?? altMethods;
  const methodById = (id: string): AltAuthMethod | undefined =>
    altMethods.find((method) => method.id === id);
  const selected =
    options.roles ?? user.roles.filter((role) => PANEL_ROLES.includes(role));
  const errorFor = (action: UserCardAction): string | undefined =>
    options.error !== undefined && options.error.action === action
      ? options.error.message
      : undefined;

  const header = `<h1>${escapeHtml(user.displayName)}</h1>
<p class="lede">Login <strong>${escapeHtml(user.userId)}</strong> ${userStatusBadges(user, deleted, credentials)}</p>
<p class="lede">Created ${escapeHtml(toIsoString(user.createdAt))} · Updated ${escapeHtml(toIsoString(user.updatedAt))}</p>`;

  const restore = deleted
    ? `<section id="restore">
<p class="lede">This account is deleted (soft): it cannot sign in. Roles and password are kept; restore it to re-enable sign-in.</p>
<form method="post" action="${escapeHtml(`${base}/restore`)}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  <button type="submit">Restore</button>
</form>
</section>`
    : "";

  const rolesSection = deleted
    ? `<section id="roles">
<h2>Roles</h2>
<p>${roleBadges(user.roles)}</p>
</section>`
    : `<section id="roles">
<h2>Roles</h2>
${renderError(errorFor("roles"))}
<form method="post" action="${escapeHtml(`${base}/roles`)}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  ${PANEL_ROLES.map((role) => renderCheckbox("roles", role, ROLE_LABELS[role], selected.includes(role))).join("\n  ")}
  ${user.roles.includes("watch-only") ? renderCheckbox("roles", "watch-only", ROLE_LABELS["watch-only"], selected.includes("watch-only")) : ""}
  <button type="submit">Save roles</button>
</form>
</section>`;

  const profileSection = deleted
    ? `<section id="profile">
<h2>Profile</h2>
<p>Display name: ${escapeHtml(user.displayName)}</p>
<p class="lede">Subject id (immutable): <code>${escapeHtml(user.subjectId)}</code></p>
</section>`
    : `<section id="profile">
<h2>Profile</h2>
${renderError(errorFor("profile"))}
<form method="post" action="${escapeHtml(`${base}/profile`)}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  <label for="displayName">Display name</label>
  <input id="displayName" name="displayName" value="${escapeHtml(options.displayName ?? user.displayName)}" maxlength="${String(MAX_DISPLAY_NAME_LENGTH)}" required>
  <button type="submit">Save profile</button>
</form>
<p class="lede">Subject id (immutable): <code>${escapeHtml(user.subjectId)}</code></p>
</section>`;

  const stateSection = deleted
    ? ""
    : `<section id="state">
<h2>Account state</h2>
${renderError(errorFor("state"))}
${renderError(errorFor("delete"))}
<form method="post" action="${escapeHtml(`${base}/${user.disabled ? "enable" : "disable"}`)}" class="inline">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  <button class="secondary" type="submit">${user.disabled ? "Enable" : "Disable"}</button>
</form>
<p class="lede">${user.disabled ? "This account is disabled and cannot sign in." : "Disabling revokes every session of the user."}</p>
<form method="post" action="${escapeHtml(`${base}/delete`)}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  ${renderCheckbox("confirmDelete", "1", "I understand the user will be signed out and moved to Deleted", false)}
  <button class="danger" type="submit">Delete</button>
</form>
</section>`;

  const passwordSection = deleted
    ? ""
    : `<section id="password">
<h2>${user.passwordHash === undefined ? "Set password" : "Reset password"}</h2>
${renderError(errorFor("password"))}
<form method="post" action="${escapeHtml(`${base}/password`)}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  <label for="password">New password (at least ${String(MIN_PASSWORD_LENGTH)} characters)</label>
  <input id="password" name="password" type="password" autocomplete="new-password" minlength="${String(MIN_PASSWORD_LENGTH)}" required>
  <button type="submit">${user.passwordHash === undefined ? "Set password" : "Reset password"}</button>
</form>
<p class="lede">${user.passwordHash === undefined ? "This account has no password yet (it signs in with a key)." : "Resetting the password revokes every session of the user."}</p>
</section>`;

  const authRows = credentials.methods.map((binding) => {
    const method = methodById(binding.method);
    const shownKey =
      method === undefined
        ? binding.externalId
        : method.formatExternalId(binding.externalId);
    const unlink = deleted
      ? ""
      : `<form method="post" action="${escapeHtml(`${base}/auth-methods/unlink`)}" class="inline">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  <input type="hidden" name="method" value="${escapeHtml(binding.method)}">
  <input type="hidden" name="externalId" value="${escapeHtml(binding.externalId)}">
  <button class="secondary" type="submit">Unlink</button>
</form>`;
    return [
      escapeHtml(method?.label ?? binding.method),
      `<code>${escapeHtml(shownKey)}</code>`,
      escapeHtml(toIsoString(binding.createdAt)),
      binding.lastUsedAt === undefined
        ? "never"
        : escapeHtml(toIsoString(binding.lastUsedAt)),
      unlink,
    ];
  });
  const passwordRow = [
    "Password",
    credentials.password ? "set" : "not set",
    "",
    "",
    "",
  ];
  // Привязка к выключенному методу разрешена, но вход по ней не сработает до
  // включения в RELAY_AUTH_METHODS — админ должен это видеть (§7.6, §8.3).
  const disabledMethodNotes = [...new Set(credentials.methods.map((item) => item.method))]
    .filter((id) => !enabledAltMethods.some((method) => method.id === id))
    .map(
      (id) =>
        `<p class="lede">method ${escapeHtml(id)} is not enabled — sign-in won't work until RELAY_AUTH_METHODS includes ${escapeHtml(id)}</p>`,
    )
    .join("\n");
  const methodField =
    enabledAltMethods.length === 1
      ? `<input type="hidden" name="method" value="${escapeHtml(enabledAltMethods[0]?.id ?? "")}">`
      : `<label for="method">Method</label>
  <select id="method" name="method">
${enabledAltMethods.map((method) => `    <option value="${escapeHtml(method.id)}">${escapeHtml(method.label)}</option>`).join("\n")}
  </select>`;
  const linkForm =
    deleted || enabledAltMethods.length === 0
      ? ""
      : `<form method="post" action="${escapeHtml(`${base}/auth-methods`)}">
  <input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
  ${methodField}
  <label for="externalId">npub or hex public key</label>
  <input id="externalId" name="externalId" required>
  <button type="submit">Link</button>
</form>
<p class="lede">Linking a key does not require a signature: only administrators can do it, and every link is written to the audit log.</p>`;
  const authMethodsSection = `<section id="auth-methods">
<h2>Sign-in methods</h2>
${renderError(errorFor("auth-methods"))}
${renderTable({
  head: ["Method", "Key", "Linked", "Last used", ""],
  rows: [passwordRow, ...authRows],
  empty: "No sign-in methods.",
})}
${disabledMethodNotes}
${linkForm}
</section>`;

  const dshSection = user.roles.includes("owner")
    ? renderDshSetupInstructions(user, { publicUrl: options.publicUrl })
    : "";

  return layout({
    title: `${user.userId} — admin panel`,
    nav: panelNav("users", csrf),
    body: `${header}
${restore}
${rolesSection}
${profileSection}
${stateSection}
${passwordSection}
${authMethodsSection}
${dshSection}
<p><a href="${escapeHtml(`${ADMIN_UI_ROOT}audit?user=${encodeURIComponent(user.userId)}`)}">Audit log for this user</a> · <a href="${ADMIN_UI_ROOT}">Back to users</a></p>`,
  });
}

/**
 * Страница аудита (§7.2): последние 100 событий, фильтр `?user=<id>`.
 * @param options - события (новые сверху), фильтр по пользователю и CSRF.
 * @returns HTML.
 */
export function renderAuditPage(options: {
  readonly events: readonly Readonly<Record<string, unknown>>[];
  readonly filter: string;
  readonly csrf: string;
}): string {
  const rows = options.events.map((event) => [
    escapeHtml(toIsoString(Number(event["at"]))),
    escapeHtml(String(event["event"] ?? "")),
    escapeHtml(String(event["actor_key"] ?? "-")),
    escapeHtml(String(event["outcome"] ?? "")),
    escapeHtml(String(event["detail"] ?? "")),
  ]);
  return layout({
    title: "Audit — admin panel",
    nav: panelNav("audit", options.csrf),
    body: `<h1>Audit</h1>
<form method="get" action="${ADMIN_UI_ROOT}audit">
  <label for="user">Filter by user (substring <code>user=&lt;id&gt;</code> in details)</label>
  <input id="user" name="user" value="${escapeHtml(options.filter)}">
  <button class="secondary" type="submit">Filter</button>
</form>
${renderTable({
  head: ["Time", "Event", "Actor", "Outcome", "Detail"],
  rows,
  empty: "No audit events.",
})}`,
  });
}
