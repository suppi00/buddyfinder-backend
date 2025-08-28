// src/middlewares/authMiddleware.ts

import { Request, Response, NextFunction } from "express";
import jwt, { JwtPayload, TokenExpiredError } from "jsonwebtoken";
import User, { IUser } from "../models/User"; // Mongoose User model & IUser type

// 🔒 Optional denylist check (used by /logout to revoke the current token)
import { isTokenRevoked } from "../utils/tokenBlacklist";

// Extend Express Request to include:
// 1) "headers.authorization" with type-safe definition
// 2) "user" field where we will attach the authenticated user
export interface AuthRequest extends Request {
    headers: {
        authorization?: string; // optional Authorization header
        [key: string]: string | string[] | undefined; // allow other headers too
    };
    user?: IUser | null; // populated after JWT verification
}

// Custom type for JWT payload
interface DecodedToken extends JwtPayload {
    id: string; // we expect JWT to contain user "id"
}

/**
 * Middleware: Protect routes with JWT authentication
 * - Reads Bearer token from Authorization header
 * - (Optional) Denylist check to support logout
 * - Verifies token and loads user (without password)
 */
export const protect = async (
    req: AuthRequest,
    res: Response,
    next: NextFunction
): Promise<Response | void> => {
    // ✅ Expect "Authorization: Bearer <token>"
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({ message: "Not authorized, no token" });
    }

    // Extract token from "Bearer <token>"
    const token = authHeader.split(" ")[1];
    if (!token) {
        return res.status(401).json({ message: "Not authorized, token missing" });
    }

    // 🔒 If you implement logout with a denylist, block revoked tokens here
    if (isTokenRevoked(token)) {
        return res.status(401).json({ message: "Token revoked" });
    }

    try {
        // ✅ Verify token with secret
        const decoded = jwt.verify(token, process.env.JWT_SECRET as string) as DecodedToken;

        // ✅ Attach user to request object (excluding password)
        const user = await User.findById(decoded.id).select("-password");
        if (!user) {
            return res.status(401).json({ message: "User not found" });
        }
        req.user = user;

        // ✅ All good → continue to controller
        return next();
    } catch (error) {
        // ⚠️ If token invalid or expired, respond clearly
        if (error instanceof TokenExpiredError) {
            return res.status(401).json({ message: "Token expired" });
        }
        return res.status(401).json({ message: "Not authorized, token failed" });
    }
};
