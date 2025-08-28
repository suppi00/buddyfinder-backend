import { Request, Response } from "express";
import bcrypt from "bcryptjs";
import { validationResult } from "express-validator";

import User, { IUser } from "../models/User";
import generateToken from "../utils/generateToken";
import { AuthRequest } from "../middlewares/authMiddleware";

import {
    generateNumericOtp,
    hashOtp,
    verifyOtp as verifyOtpHash,
    minutesFromNow,
    OTP_TTL_MINUTES,
    OTP_RESEND_COOLDOWN_SEC,
    OTP_MAX_ATTEMPTS,
} from "../utils/otp";
import { sendOtpMail } from "../utils/mailer";
import { revokeToken } from "../utils/tokenBlacklist";

/**
 * Helper: create & email an OTP for a user and persist metadata
 */
async function issueOtp(user: IUser): Promise<{ devOtp?: string }> {
    const otp = generateNumericOtp();
    user.emailOtpHash = await hashOtp(otp);
    user.emailOtpExpiresAt = minutesFromNow(OTP_TTL_MINUTES);
    user.emailOtpAttemptCount = 0;
    user.emailOtpLastSentAt = new Date();
    await user.save();

    // fire-and-forget email (don't block response if email provider is slow)
    sendOtpMail({ to: user.email, name: user.name, otp }).catch((e) =>
        console.error("sendOtpMail failed:", e)
    );

    // For local/dev convenience only (never return OTP in prod)
    const isProd = process.env.NODE_ENV === "production";
    return isProd ? {} : { devOtp: otp };
}

/**
 * @desc    Register a new user -> send OTP (no login until verified)
 * @route   POST /api/auth/signup
 * @access  Public
 */
export const signup = async (req: Request, res: Response): Promise<Response> => {
    console.log("Signup Request received...");
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { name, email, password }: { name: string; email: string; password: string } = req.body;

    try {
        // If a verified account exists, block
        const existing: IUser | null = await User.findOne({ email }).select("+password +emailOtpHash");
        if (existing && existing.emailVerified) {
            return res.status(400).json({ message: "User already exists" });
        }

        // If there is an unverified stub, reuse it; otherwise create new
        let user: IUser;
        if (existing) {
            user = existing;
            // rehash password (user may be retrying with a different password)
            user.password = await bcrypt.hash(password, 10);
            await user.save();
        } else {
            const hashedPassword = await bcrypt.hash(password, 10);
            user = await User.create({ name, email, password: hashedPassword, emailVerified: false });
        }

        const extra = await issueOtp(user);

        return res.status(201).json({
            message: "OTP sent to your email",
            email,
            next: "verify_otp",
            ...extra, // dev only
        });
    } catch (error) {
        console.error(error);
        return res.status(500).json({ message: "Server error" });
    }
};

/**
 * @desc    Verify email with OTP -> mark verified & return JWT
 * @route   POST /api/auth/verify-otp
 * @access  Public
 */
export const verifyOtp = async (req: Request, res: Response): Promise<Response> => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { email, otp }: { email: string; otp: string } = req.body;

    try {
        const user = await User.findOne({ email }).select("+password +emailOtpHash");
        if (!user) return res.status(400).json({ message: "Invalid request" });
        if (user.emailVerified) return res.status(200).json({
            _id: user.id, name: user.name, email: user.email, token: generateToken(user.id),
        });

        // basic checks
        if (!user.emailOtpHash || !user.emailOtpExpiresAt) {
            return res.status(400).json({ message: "No active OTP. Please request a new code." });
        }
        if (user.emailOtpExpiresAt.getTime() < Date.now()) {
            return res.status(400).json({ message: "OTP expired. Please request a new code." });
        }
        if (user.emailOtpAttemptCount >= OTP_MAX_ATTEMPTS) {
            return res.status(429).json({ message: "Too many attempts. Request a new code." });
        }

        const ok = await verifyOtpHash(otp, user.emailOtpHash);
        user.emailOtpAttemptCount += 1;

        if (!ok) {
            await user.save();
            return res.status(400).json({ message: "Incorrect code" });
        }

        // success
        user.emailVerified = true;
        user.emailOtpHash = null;
        user.emailOtpExpiresAt = null;
        user.emailOtpAttemptCount = 0;
        await user.save();

        return res.json({
            _id: user.id,
            name: user.name,
            email: user.email,
            token: generateToken(user.id),
        });
    } catch (err) {
        console.error(err);
        return res.status(500).json({ message: "Server error" });
    }
};

/**
 * @desc    Resend OTP (cooldown enforced)
 * @route   POST /api/auth/resend-otp
 * @access  Public
 */
export const resendOtp = async (req: Request, res: Response): Promise<Response> => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { email }: { email: string } = req.body;

    try {
        const user = await User.findOne({ email });
        if (!user) return res.status(400).json({ message: "Invalid request" });
        if (user.emailVerified) return res.status(400).json({ message: "Email already verified" });

        const now = Date.now();
        if (user.emailOtpLastSentAt && now - user.emailOtpLastSentAt.getTime() < OTP_RESEND_COOLDOWN_SEC * 1000) {
            const wait = Math.ceil((OTP_RESEND_COOLDOWN_SEC * 1000 - (now - user.emailOtpLastSentAt.getTime())) / 1000);
            return res.status(429).json({ message: `Please wait ${wait}s before requesting another code.` });
        }

        const extra = await issueOtp(user);
        return res.json({ message: "OTP resent", email, ...extra });
    } catch (err) {
        console.error(err);
        return res.status(500).json({ message: "Server error" });
    }
};

/**
 * @desc    Login (blocked until email verified)
 * @route   POST /api/auth/login
 * @access  Public
 */
export const login = async (req: Request, res: Response): Promise<Response> => {
    console.log("Login Request received...");
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { email, password }: { email: string; password: string } = req.body;
    console.log('Received:', { email, password })
    try {
        const user: IUser | null = await User.findOne({ email }).select("+password");
        if (!user) return res.status(400).json({ message: "Invalid credentials" });

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ message: "Invalid credentials" });

        if (!user.emailVerified) {
            // Do not reveal existence of account unnecessarily; but give guidance
            return res.status(403).json({
                message: "Email not verified. Please verify with the OTP sent to your email.",
                needsVerification: true,
            });
        }

        return res.json({
            _id: user.id,
            name: user.name,
            email: user.email,
            token: generateToken(user.id),
        });
    } catch (error) {
        console.error(error);
        return res.status(500).json({ message: "Server error" });
    }
};

/**
 * @desc    Logout current session (revoke token)
 * @route   POST /api/auth/logout
 * @access  Private
 */
export const logout = async (req: Request, res: Response): Promise<Response> => {
    // read token from Authorization: Bearer <token> (or cookie if you add one)
    const auth = req.headers.authorization;
    const token =
        auth?.startsWith("Bearer ") ? auth.slice(7) : (req as any).cookies?.jwt;

    if (token) {
        revokeToken(token);
    }

    // if you store jwt in a cookie, clear it as well (optional)
    if (process.env.AUTH_COOKIE_NAME) {
        res.clearCookie(process.env.AUTH_COOKIE_NAME, {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "lax",
        });
    }

    return res.status(200).json({ message: "Logged out" });
};

/**
 * @desc    Get logged-in user's profile
 * @route   GET /api/auth/profile
 * @access  Private
 */
export const getProfile = async (req: AuthRequest, res: Response): Promise<Response> => {
    if (!req.user) return res.status(401).json({ message: "Not authorized" });
    return res.json(req.user);
};
