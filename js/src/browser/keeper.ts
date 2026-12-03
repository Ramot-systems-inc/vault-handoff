/*
 * Keeps the DB password in this tab's memory only (SPEC section 8.4), and
 * shares it with other tabs of the same origin, for the same user, over a
 * BroadcastChannel: in-browser IPC that never touches the network or the
 * disk. Closing every tab forgets it.
 */

type Message =
    | { type: "ask"; userId: string }
    | { type: "give"; userId: string; password: string }
    | { type: "forget" };

export type MemoryKeeper = {
    /** The password, if this tab holds it for `userId`. */
    get(): string | null;
    /** Holds it, and offers it to this user's other tabs. */
    set(password: string): void;
    /** Asks this user's other tabs; resolves with null after `timeoutMs` (default 300). */
    ask(timeoutMs?: number): Promise<string | null>;
    /** Drops it here and (by default) in every tab. */
    forget(everywhere?: boolean): void;
    close(): void;
};

export function createMemoryKeeper(options: { appId: string; userId: string }): MemoryKeeper {
    const { appId, userId } = options;
    let password: string | null = null;
    const waiters = new Set<(p: string) => void>();
    const channel: BroadcastChannel | null =
        typeof BroadcastChannel === "undefined"
            ? null
            : new BroadcastChannel(`vault-handoff:${appId}`);

    const post = (m: Message) => channel?.postMessage(m);

    if (channel) {
        channel.onmessage = (event: MessageEvent<Message>) => {
            const m = event.data;
            if (!m || typeof m !== "object") return;
            if (m.type === "forget") {
                password = null;
                return;
            }
            if (m.userId !== userId) return;
            if (m.type === "ask" && password) post({ type: "give", userId, password });
            if (m.type === "give" && typeof m.password === "string") {
                password = m.password;
                for (const w of waiters) w(m.password);
                waiters.clear();
            }
        };
    }

    return {
        get: () => password,
        set(value: string) {
            password = value;
            post({ type: "give", userId, password: value });
        },
        ask(timeoutMs = 300) {
            if (password) return Promise.resolve(password);
            if (!channel) return Promise.resolve(null);
            return new Promise((resolve) => {
                const done = (p: string | null) => {
                    clearTimeout(timer);
                    waiters.delete(done as (p: string) => void);
                    resolve(p);
                };
                const timer = setTimeout(() => done(null), timeoutMs);
                waiters.add(done as (p: string) => void);
                post({ type: "ask", userId });
            });
        },
        forget(everywhere = true) {
            password = null;
            if (everywhere) post({ type: "forget" });
        },
        close() {
            password = null;
            waiters.clear();
            channel?.close();
        },
    };
}
