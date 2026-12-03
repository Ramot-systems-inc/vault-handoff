/*
 * The donor side of the hand-off (SPEC section 8.3): a verified tab that
 * holds the password answers colleagues' requests, after asking its user
 * (`approve`, the default) or silently (`auto`).
 */
import { VaultError, type HandoffRequestForDonor } from "../protocol.js";
import type { VaultClient } from "./client.js";

export type DonorOptions = {
    client: VaultClient;
    /** The password this tab holds (e.g. `keeper.get`), or null. */
    getPassword: () => string | null;
    mode?: "approve" | "auto";
    /** `approve` mode: ask the user. Resolve true to hand the password over. */
    confirm?: (request: HandoffRequestForDonor) => Promise<boolean>;
    /** Poll for requests every N ms as well as on `check()`. 0 (default): only on `check()`. */
    pollMs?: number;
    onAnswered?: (request: HandoffRequestForDonor) => void;
    onError?: (error: unknown) => void;
};

export type Donor = {
    /** Looks for open requests now (call it when the server nudges). */
    check(): Promise<void>;
    stop(): void;
};

export function createDonor(options: DonorOptions): Donor {
    const {
        client,
        getPassword,
        mode = "approve",
        confirm,
        pollMs = 0,
        onAnswered,
        onError,
    } = options;
    if (mode === "approve" && !confirm)
        throw new Error('vault-handoff: mode "approve" needs a confirm callback');
    const seen = new Set<string>();
    let running: Promise<void> | null = null;
    let stopped = false;

    async function handle(request: HandoffRequestForDonor): Promise<void> {
        seen.add(request.id);
        if (mode === "approve" && !(await confirm!(request))) return;
        const password = getPassword();
        if (!password || stopped || Date.now() > request.expiresAt) return;
        try {
            await client.answer(request, password);
            onAnswered?.(request);
        } catch (e) {
            // Another colleague was first, or the request expired meanwhile.
            if (e instanceof VaultError && (e.code === "conflict" || e.code === "gone")) return;
            throw e;
        }
    }

    async function run(): Promise<void> {
        if (stopped || !getPassword()) return;
        let open: Array<HandoffRequestForDonor>;
        try {
            open = await client.openRequests();
        } catch (e) {
            // Not verified (yet), or locked: nothing to give.
            if (
                e instanceof VaultError &&
                ["unverified", "locked", "forbidden", "refresh"].includes(e.code)
            )
                return;
            throw e;
        }
        await Promise.all(open.filter((r) => !seen.has(r.id)).map(handle));
    }

    function check(): Promise<void> {
        running ??= run()
            .catch((e) => onError?.(e))
            .finally(() => {
                running = null;
            });
        return running;
    }

    const timer = pollMs > 0 ? setInterval(() => void check(), pollMs) : null;

    return {
        check,
        stop() {
            stopped = true;
            if (timer) clearInterval(timer);
        },
    };
}
