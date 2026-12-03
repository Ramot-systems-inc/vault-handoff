/*
 * Security alerts (SPEC section 10): attempts to guess the password over the
 * network, tamper with the protocol, or talk a colleague's browser into
 * handing the password over raise a loud event in a staff channel.
 *
 * On by default: with no `alerts` option the destination comes from the
 * environment (`alertsFromEnv`), shared by every app. `alerts: false` or
 * `VAULT_HANDOFF_ALERTS=off` opts out. Every event is also logged.
 */
import type { Principal } from "../protocol.js";

export type SecurityEventKind =
    | "password_guessing"
    | "tampered_message"
    | "challenge_misuse"
    | "handoff_denied"
    | "handoff_declined"
    | "handoff_flood"
    | "handoff_probe"
    | "unauthorized_action"
    | "unknown_route"
    | "attestation_failed";

export type SecurityEvent = {
    kind: SecurityEventKind;
    appId: string;
    at: number;
    /** The suspect (for `handoff_declined`, the requester). */
    userId?: string;
    username?: string;
    name?: string;
    ip?: string;
    /** What happened. May hold attacker-chosen text: format it safely. */
    detail: string;
    /** Alerts dropped by the flood guard since the last one sent. */
    suppressed?: number;
};

export type AlertSink = (event: SecurityEvent) => void | Promise<void>;
export type AlertsOption = false | AlertSink | ReadonlyArray<AlertSink>;

export const SECURITY_EVENT_TEXT: Readonly<
    Record<SecurityEventKind, { title: string; description: string }>
> = {
    password_guessing: {
        title: "DB password guessing",
        description: "Repeated wrong DB passwords from one login: the rate limit kicked in.",
    },
    tampered_message: {
        title: "Tampered message",
        description:
            "A sealed message or request body didn't come from the real client (it failed to decrypt or was malformed).",
    },
    challenge_misuse: {
        title: "Challenge misuse",
        description:
            "A sealed password named a challenge of another login or purpose, or one this server never issued (a replay?).",
    },
    handoff_denied: {
        title: "Banned login asked for the password",
        description: "A login the hand-off policy denies asked colleagues for the DB password.",
    },
    handoff_declined: {
        title: "Password request declined",
        description:
            "A colleague refused to hand the DB password to this login. Check who made the request.",
    },
    handoff_flood: {
        title: "Password request flood",
        description:
            "One login keeps asking colleagues for the DB password (trying to get someone to click approve?).",
    },
    handoff_probe: {
        title: "Hand-off probing",
        description:
            "A login poked at a hand-off it has no part in (another login's request, or its own as a donor).",
    },
    unauthorized_action: {
        title: "Unauthorized vault action",
        description:
            "A login without the DB password (or the right to share it) tried an action the app never offers it.",
    },
    unknown_route: {
        title: "Vault API probing",
        description: "A request to a vault API route that doesn't exist.",
    },
    attestation_failed: {
        title: "Hive didn't vouch for a requester",
        description:
            "Hive refused to attest the key of a login asking for the DB password, or its attestation didn't check out.",
    },
};

/**
 * `text` as one inline code span it can't break out of: the detail is the
 * attacker's own input, so a plain backtick pair would let it close the span
 * and post live Markdown (links, `@all`) into the staff channel. A fence
 * longer than any backtick run inside never closes early, and Mattermost
 * neither renders nor notifies mentions inside code.
 */
export function markdownCodeSpan(text: string): string {
    const flat = text.replace(/\s*[\r\n]+\s*/g, " ") || "-";
    const longestRun = Math.max(0, ...(flat.match(/`+/g) ?? []).map((run) => run.length));
    const fence = "`".repeat(longestRun + 1);
    const pad = /^`|`$/.test(flat) ? " " : "";
    return `${fence}${pad}${flat}${pad}${fence}`;
}

export function formatSecurityAlert(e: SecurityEvent): string {
    const { title, description } = SECURITY_EVENT_TEXT[e.kind];
    const who = e.userId
        ? [
              e.name ? markdownCodeSpan(e.name) : null,
              e.username ? `username ${markdownCodeSpan(e.username)}` : null,
              `user id ${markdownCodeSpan(e.userId)}`,
          ]
              .filter(Boolean)
              .join(", ")
        : "not logged in";
    return [
        `:rotating_light: **Security alert (${markdownCodeSpan(e.appId)}): ${title}**`,
        description,
        `Who: ${who}`,
        `Network address: ${e.ip ? markdownCodeSpan(e.ip) : "unknown"}`,
        `Details: ${markdownCodeSpan(e.detail)}`,
        `Time: ${new Date(e.at).toISOString()}`,
        ...(e.suppressed
            ? [`(${e.suppressed} more alerts were held back by the flood guard)`]
            : []),
    ].join("\n");
}

type PostOptions = {
    /** E.g. a fetch with an undici dispatcher for a self-signed certificate. */
    fetch?: typeof fetch;
    format?: (event: SecurityEvent) => string;
};

async function expectOk(response: Response, what: string): Promise<void> {
    if (!response.ok)
        throw new Error(`${what} failed (HTTP ${response.status}): ${await response.text()}`);
}

/** Posts to a Mattermost incoming webhook. */
export function mattermostWebhookAlerts(url: string, options: PostOptions = {}): AlertSink {
    const doFetch = options.fetch ?? fetch;
    const format = options.format ?? formatSecurityAlert;
    return async (event) => {
        const response = await doFetch(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ text: format(event) }),
        });
        await expectOk(response, "Mattermost webhook");
    };
}

const CHANNEL_ID = /^[a-z0-9]{26}$/;

/**
 * Posts as a Mattermost bot (`POST /api/v4/posts`). `channel` is a channel
 * URL (`https://chat/<team>/channels/<name>`), looked up once, or a channel id.
 */
export function mattermostBotAlerts(
    options: PostOptions & { serverUrl: string; token: string; channel: string },
): AlertSink {
    const doFetch = options.fetch ?? fetch;
    const format = options.format ?? formatSecurityAlert;
    const base = options.serverUrl.replace(/\/+$/, "");
    const auth = { Authorization: `Bearer ${options.token}` };
    let channelId: string | null = CHANNEL_ID.test(options.channel.trim())
        ? options.channel.trim()
        : null;

    async function resolveChannel(): Promise<string> {
        if (channelId) return channelId;
        const parts = new URL(options.channel.trim()).pathname.split("/").filter(Boolean);
        if (parts.length < 3 || parts[parts.length - 2] !== "channels")
            throw new Error(`'${options.channel}' is not a Mattermost channel URL`);
        const [team, , name] = parts.slice(-3).map(decodeURIComponent);
        const url = `${base}/api/v4/teams/name/${encodeURIComponent(team)}/channels/name/${encodeURIComponent(name)}`;
        const response = await doFetch(url, { headers: auth });
        await expectOk(response, "Mattermost channel lookup");
        channelId = ((await response.json()) as { id: string }).id;
        return channelId;
    }

    return async (event) => {
        const response = await doFetch(`${base}/api/v4/posts`, {
            method: "POST",
            headers: { ...auth, "Content-Type": "application/json" },
            body: JSON.stringify({ channel_id: await resolveChannel(), message: format(event) }),
        });
        await expectOk(response, "Mattermost post");
    };
}

/**
 * Tweets through Peek-a-Boo's staff tweet channel, as Bluz does
 * (`POST <url>/api/tweet/student` with a Hive bearer token).
 */
export function peekabooAlerts(
    options: PostOptions & {
        url: string;
        /** A Hive access token (e.g. the app's Hive service account). */
        getAccessToken: () => string | Promise<string>;
        /** How the tweet names its sender. Default "vault-handoff". */
        commander?: string;
    },
): AlertSink {
    const doFetch = options.fetch ?? fetch;
    const format = options.format ?? formatSecurityAlert;
    const url = `${options.url.replace(/\/+$/, "")}/api/tweet/student`;
    return async (event) => {
        const response = await doFetch(url, {
            method: "POST",
            redirect: "manual",
            headers: {
                Authorization: `Bearer ${await options.getAccessToken()}`,
                "Content-Type": "application/json",
            },
            body: JSON.stringify({
                commander: options.commander ?? "vault-handoff",
                message: format(event),
            }),
        });
        // Peek-a-Boo answers 200 with `{ status: -1 }` on failure.
        const body = response.ok
            ? ((await response.json().catch(() => null)) as { status?: number } | null)
            : null;
        if (body?.status !== 0)
            throw new Error(`Peek-a-Boo tweet failed (HTTP ${response.status})`);
    };
}

const OFF = /^(0|off|false|no|disabled?)$/i;

/**
 * The destinations every app shares, from the environment. False when
 * `VAULT_HANDOFF_ALERTS` is off; an empty list when nothing is configured.
 *
 * - `VAULT_HANDOFF_ALERT_WEBHOOK`: a Mattermost incoming-webhook URL, or
 * - `MATTERMOST_URL` + `MATTERMOST_ACCESS_TOKEN` + `VAULT_HANDOFF_ALERT_CHANNEL`
 *   (channel URL or id; falls back to `TWEET_CHANNEL_URL`).
 */
export function alertsFromEnv(
    env: Record<string, string | undefined> = process.env,
): Array<AlertSink> | false {
    if (OFF.test(env.VAULT_HANDOFF_ALERTS?.trim() ?? "")) return false;
    const sinks: Array<AlertSink> = [];
    const webhook = env.VAULT_HANDOFF_ALERT_WEBHOOK?.trim();
    if (webhook) sinks.push(mattermostWebhookAlerts(webhook));
    const serverUrl = env.MATTERMOST_URL?.trim();
    const token = env.MATTERMOST_ACCESS_TOKEN?.trim();
    const channel = env.VAULT_HANDOFF_ALERT_CHANNEL?.trim() || env.TWEET_CHANNEL_URL?.trim() || "";
    if (!webhook && serverUrl && token && channel)
        sinks.push(mattermostBotAlerts({ serverUrl, token, channel }));
    return sinks;
}

const THROTTLE_MS = 5 * 60_000;
const GLOBAL_WINDOW_MS = 10 * 60_000;
const GLOBAL_MAX = 30;
const MAX_DETAIL = 300;

export type Alerter = (
    kind: SecurityEventKind,
    who: Pick<Principal, "userId" | "username" | "name" | "ip"> | null,
    detail: string,
) => void;

/**
 * The vault's alert function: logs every event, and sends it to the sinks
 * unless the same kind from the same login was sent in the last 5 minutes
 * or 30 alerts went out in the last 10 (so an attacker can't flood the
 * channel). Never throws, never blocks the request.
 */
export function createAlerter(
    appId: string,
    option: AlertsOption | undefined,
    now: () => number,
    env?: Record<string, string | undefined>,
): Alerter {
    let sinks: ReadonlyArray<AlertSink>;
    if (option === false) sinks = [];
    else if (typeof option === "function") sinks = [option];
    else if (option) sinks = option;
    else {
        const fromEnv = alertsFromEnv(env);
        sinks = fromEnv || [];
        if (fromEnv && !fromEnv.length)
            console.warn(
                `[vault-handoff] ${appId}: security alerts have no destination. Set VAULT_HANDOFF_ALERT_WEBHOOK, or MATTERMOST_URL + MATTERMOST_ACCESS_TOKEN + VAULT_HANDOFF_ALERT_CHANNEL; VAULT_HANDOFF_ALERTS=off turns them off.`,
            );
    }
    const lastSent = new Map<string, number>();
    let windowStart = 0;
    let sentInWindow = 0;
    let suppressed = 0;

    return (kind, who, detail) => {
        const t = now();
        const event: SecurityEvent = {
            kind,
            appId,
            at: t,
            detail: detail.length > MAX_DETAIL ? `${detail.slice(0, MAX_DETAIL)}…` : detail,
            ...(who?.userId ? { userId: who.userId } : {}),
            ...(who?.username ? { username: who.username } : {}),
            ...(who?.name ? { name: who.name } : {}),
            ...(who?.ip ? { ip: who.ip } : {}),
        };
        console.warn(
            `[vault-handoff] SECURITY ${appId} ${kind} user=${JSON.stringify(event.userId ?? null)} ip=${JSON.stringify(event.ip ?? null)} ${JSON.stringify(event.detail)}`,
        );
        if (!sinks.length) return;

        const key = `${kind}\0${event.userId ?? event.ip ?? "-"}`;
        const last = lastSent.get(key);
        if (last !== undefined && t - last < THROTTLE_MS) return;
        if (t - windowStart >= GLOBAL_WINDOW_MS) {
            windowStart = t;
            sentInWindow = 0;
        }
        if (sentInWindow >= GLOBAL_MAX) {
            suppressed++;
            return;
        }
        sentInWindow++;
        if (lastSent.size > 1000) lastSent.clear();
        lastSent.set(key, t);
        if (suppressed) {
            event.suppressed = suppressed;
            suppressed = 0;
        }
        const failed = (e: unknown) =>
            console.error(
                "[vault-handoff] security alert failed to send:",
                e instanceof Error ? e.message : e,
            );
        for (const sink of sinks) {
            try {
                const sending = sink(event);
                if (sending instanceof Promise) sending.catch(failed);
            } catch (e) {
                failed(e);
            }
        }
    };
}
