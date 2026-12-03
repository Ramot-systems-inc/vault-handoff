/*
 * The HTTP binding (SPEC section 9), framework-agnostic: give it the method,
 * the path below the mount prefix, the parsed JSON body and the principal;
 * get back a status and a JSON body. next.ts wraps it for the App Router.
 */
import { VaultError, type Principal } from "../protocol.js";
import type { Vault } from "./vault.js";

export type VaultHttpRequest = {
    method: string;
    /** Path segments below the mount prefix, e.g. ["handoff", "<id>"]. */
    path: ReadonlyArray<string>;
    body: unknown;
    principal: Principal | null;
};

export type VaultHttpResponse = { status: number; body: unknown };

export const NO_STORE_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Type": "application/json",
} as const;

function field(body: unknown, key: string): unknown {
    return body && typeof body === "object" ? (body as Record<string, unknown>)[key] : undefined;
}

async function route<H>(vault: Vault<H>, req: VaultHttpRequest): Promise<unknown> {
    const { method, path, body, principal: p } = req;
    const [head, rid, ...rest] = path;
    if (rest.length) throw new VaultError("not_found", "Unknown route");
    const key = `${method.toUpperCase()} ${head ?? ""}${rid === undefined ? "" : "/:id"}`;

    if (key !== "GET status" && !p) throw new VaultError("unauthenticated", "Log in first");
    switch (key) {
        case "GET status":
            if (!p) throw new VaultError("unauthenticated", "Log in first");
            return vault.status(p);
        case "POST challenge":
            return vault.issueChallenge(p, field(body, "purpose"));
        case "POST submit":
            return vault.submit(p, field(body, "purpose"), field(body, "sealed"));
        case "POST change":
            return vault.change(p, field(body, "sealed"));
        case "POST lock":
            return vault.lockBy(p);
        case "POST handoff":
            return vault.requestHandoff(p, field(body, "publicKey"));
        case "GET handoff":
            return vault.listHandoffs(p);
        case "GET handoff/:id":
            return vault.pollHandoff(p, rid!);
        case "PUT handoff/:id":
            return vault.answerHandoff(p, rid!, field(body, "sealed"));
        default:
            throw new VaultError("not_found", "Unknown route");
    }
}

/** Never throws: errors become SPEC section 9 error bodies. */
export async function handleVaultRequest<H>(
    vault: Vault<H>,
    req: VaultHttpRequest,
): Promise<VaultHttpResponse> {
    try {
        return { status: 200, body: await route(vault, req) };
    } catch (error) {
        if (error instanceof VaultError) return { status: error.status, body: error.toBody() };
        console.error("[vault-handoff] request failed:", error);
        return { status: 500, body: { error: { code: "internal", message: "Internal error" } } };
    }
}
