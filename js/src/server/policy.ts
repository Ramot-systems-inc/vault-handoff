/*
 * The shared hand-off policy (SPEC section 8.3): which staff a donor's browser
 * may hand the password to unattended (`auto`), which only after a person
 * approves (`manual`), and which never (`deny`). One JSON file, the same
 * format for every app, so Madash and DAPI can share it:
 *
 *   { "default": "manual", "auto": ["dana"], "manual": ["guest.staff"], "deny": ["id:42"] }
 *
 * Entries are Hive usernames (case-insensitive) or `id:<user id>`. The most
 * restrictive match wins: deny, then manual, then auto, then `default`.
 */
import { readFileSync, statSync } from "node:fs";

import type { HandoffApproval, Principal } from "../protocol.js";

export type HandoffPolicy = {
    default: HandoffApproval;
    auto: ReadonlyArray<string>;
    manual: ReadonlyArray<string>;
    deny: ReadonlyArray<string>;
};

/**
 * `undefined`: the file `VAULT_HANDOFF_POLICY` names, else everyone `manual`.
 * A string: a policy file, re-read when it changes. A function: called per use.
 */
export type HandoffPolicySource = Partial<HandoffPolicy> | string | (() => HandoffPolicy);

export const DEFAULT_POLICY: HandoffPolicy = { default: "manual", auto: [], manual: [], deny: [] };

const APPROVALS: ReadonlyArray<HandoffApproval> = ["auto", "manual", "deny"];
const KEYS = new Set(["default", "auto", "manual", "deny", "comment", "$schema"]);

const norm = (entry: string) => entry.trim().toLowerCase();

export function parseHandoffPolicy(raw: unknown, where = "hand-off policy"): HandoffPolicy {
    if (!raw || typeof raw !== "object" || Array.isArray(raw))
        throw new Error(`${where}: must be a JSON object`);
    const r = raw as Record<string, unknown>;
    for (const key of Object.keys(r))
        if (!KEYS.has(key)) throw new Error(`${where}: unknown key "${key}"`);
    const def = r.default ?? "manual";
    if (!APPROVALS.includes(def as HandoffApproval))
        throw new Error(`${where}: "default" must be "auto", "manual" or "deny"`);
    const list = (key: string): Array<string> => {
        const v = r[key] ?? [];
        if (!Array.isArray(v) || v.some((x) => typeof x !== "string" || !x.trim()))
            throw new Error(`${where}: "${key}" must be a list of usernames or "id:<user id>"`);
        return v.map(norm);
    };
    return {
        default: def as HandoffApproval,
        auto: list("auto"),
        manual: list("manual"),
        deny: list("deny"),
    };
}

/** The tier of a principal as a hand-off requester. */
export function approvalFor(
    policy: HandoffPolicy,
    p: Pick<Principal, "userId" | "username">,
): HandoffApproval {
    const keys = [norm(`id:${p.userId}`)];
    if (p.username) keys.push(norm(p.username));
    const listed = (list: ReadonlyArray<string>) => keys.some((k) => list.includes(k));
    if (listed(policy.deny)) return "deny";
    if (listed(policy.manual)) return "manual";
    if (listed(policy.auto)) return "auto";
    return policy.default;
}

function fileGetter(file: string): () => HandoffPolicy {
    const load = () => parseHandoffPolicy(JSON.parse(readFileSync(file, "utf8")) as unknown, file);
    let good = load(); // a broken file at startup is a startup error
    let mtime = statSync(file).mtimeMs;
    let failed = false;
    return () => {
        try {
            const m = statSync(file).mtimeMs;
            if (m !== mtime || failed) {
                good = load();
                mtime = m;
                failed = false;
            }
            return good;
        } catch (e) {
            if (!failed)
                console.error(
                    `[vault-handoff] ${file} is unreadable or invalid; nobody gets the password unattended until it's fixed:`,
                    e instanceof Error ? e.message : e,
                );
            failed = true;
            // Fail closed: nobody automatic, the deny list kept.
            return { ...DEFAULT_POLICY, deny: good.deny };
        }
    };
}

export function policyGetter(
    source: HandoffPolicySource | undefined,
    env: Record<string, string | undefined> = process.env,
): () => HandoffPolicy {
    if (typeof source === "function") return source;
    if (typeof source === "string") return fileGetter(source);
    if (source) {
        const policy = parseHandoffPolicy(source);
        return () => policy;
    }
    const file = env.VAULT_HANDOFF_POLICY?.trim();
    return file ? fileGetter(file) : () => DEFAULT_POLICY;
}
