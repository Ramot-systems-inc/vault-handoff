/*
 * Next.js App Router binding. Mount it as a catch-all route:
 *
 *   // app/api/vault/[...op]/route.ts
 *   export const runtime = "nodejs";
 *   export const dynamic = "force-dynamic";
 *   export const { GET, POST, PUT } = createVaultRouteHandlers(vault, { getPrincipal });
 *
 * Uses only the standard Request/Response, so it has no dependency on `next`.
 */
import type { Principal } from "./protocol.js";
import { handleVaultRequest, NO_STORE_HEADERS } from "./server/http.js";
import type { Vault } from "./server/vault.js";

export type RouteContext = { params: Promise<{ op?: Array<string> }> | { op?: Array<string> } };

export type VaultRouteOptions = {
    /** Resolves the caller from the request (cookie session, etc.). Null when not logged in. */
    getPrincipal: (request: Request) => Principal | null | Promise<Principal | null>;
    /**
     * The client's address, for security alerts. Default: `X-Real-IP`, else the
     * first `X-Forwarded-For` entry (what the app's nginx sets).
     */
    getIp?: (request: Request) => string | undefined;
};

const MAX_BODY_BYTES = 64 * 1024;

/** The parsed body; null for one too large or not JSON (the vault treats it as tampering). */
async function readBody(request: Request): Promise<unknown> {
    if (request.method === "GET" || request.method === "HEAD") return undefined;
    const text = await request.text();
    if (!text) return undefined;
    if (text.length > MAX_BODY_BYTES) return null;
    try {
        return JSON.parse(text);
    } catch {
        return null;
    }
}

export function defaultIp(request: Request): string | undefined {
    const real = request.headers.get("x-real-ip")?.trim();
    if (real) return real;
    return request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || undefined;
}

export function createVaultRouteHandlers<H>(vault: Vault<H>, options: VaultRouteOptions) {
    const handler = async (request: Request, ctx: RouteContext): Promise<Response> => {
        const params = await ctx.params;
        const ip = (options.getIp ?? defaultIp)(request);
        const result = await handleVaultRequest(vault, {
            method: request.method,
            path: params.op ?? [],
            body: await readBody(request),
            principal: await options.getPrincipal(request),
            ...(ip ? { ip } : {}),
        });
        return new Response(JSON.stringify(result.body), {
            status: result.status,
            headers: NO_STORE_HEADERS,
        });
    };
    return { GET: handler, POST: handler, PUT: handler };
}
