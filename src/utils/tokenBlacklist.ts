import jwt, { JwtPayload } from "jsonwebtoken";

/** token -> unix exp (seconds) */
const revoked = new Map<string, number>();

// tiny janitor to purge expired entries
setInterval(() => {
    const now = Math.floor(Date.now() / 1000);
    for (const [t, exp] of revoked) if (exp <= now) revoked.delete(t);
}, 60_000).unref();

/** Add a token to the blacklist until its exp (fallback: +1h). */
export function revokeToken(token: string): void {
    try {
        const payload = jwt.verify(token, process.env.JWT_SECRET as string) as JwtPayload;
        const exp = typeof payload.exp === "number" ? payload.exp : Math.floor(Date.now() / 1000) + 3600;
        revoked.set(token, exp);
    } catch {
        // if we can't verify (already expired etc.), block briefly anyway
        revoked.set(token, Math.floor(Date.now() / 1000) + 600);
    }
}

/** Check if a token is revoked (and lazily drop if expired). */
export function isTokenRevoked(token: string): boolean {
    const exp = revoked.get(token);
    if (!exp) return false;
    const now = Math.floor(Date.now() / 1000);
    if (exp <= now) {
        revoked.delete(token);
        return false;
    }
    return true;
}
