import bcrypt from "bcryptjs";

export const OTP_LENGTH = Number(process.env.OTP_LENGTH ?? 6);
export const OTP_TTL_MINUTES = Number(process.env.OTP_TTL_MINUTES ?? 10);
export const OTP_RESEND_COOLDOWN_SEC = Number(process.env.OTP_RESEND_COOLDOWN_SEC ?? 60);
export const OTP_MAX_ATTEMPTS = Number(process.env.OTP_MAX_ATTEMPTS ?? 5);

export function generateNumericOtp(len = OTP_LENGTH): string {
    let s = "";
    for (let i = 0; i < len; i++) s += Math.floor(Math.random() * 10);
    return s;
}

export async function hashOtp(otp: string): Promise<string> {
    return bcrypt.hash(otp, 10);
}

export async function verifyOtp(plain: string, hash: string): Promise<boolean> {
    return bcrypt.compare(plain, hash);
}

export function minutesFromNow(min: number): Date {
    return new Date(Date.now() + min * 60 * 1000);
}
