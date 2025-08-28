// src/utils/mailer.ts
import nodemailer, { Transporter } from "nodemailer";
import type SMTPTransport from "nodemailer/lib/smtp-transport";
console.log('[smtp]', process.env.SMTP_HOST, process.env.SMTP_PORT, process.env.SMTP_SECURE);

const transporter: Transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT ?? 587),
  secure: process.env.SMTP_SECURE === "true", // false for TLS upgrade on 587
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
} as SMTPTransport.Options);

export async function sendOtpMail(opts: { to: string; name?: string; otp: string }) {
  const from = process.env.SMTP_FROM ?? "no-reply@buddyfinder.app";
  const { to, name, otp } = opts;

  const html = `
    <div style="font-family: system-ui, Segoe UI, Roboto, Helvetica, Arial">
      <h2>BuddyFinder verification</h2>
      <p>Hi ${name ?? ""},</p>
      <p>Your verification code is:</p>
      <p style="font-size:24px;font-weight:700;letter-spacing:4px">${otp}</p>
      <p>This code expires in ${process.env.OTP_TTL_MINUTES ?? 10} minutes.</p>
      <p>If you didn't request this, you can ignore this email.</p>
    </div>
  `;
  return transporter.sendMail({
    from,
    to,
    subject: "Your BuddyFinder verification code",
    html,
  });
}
