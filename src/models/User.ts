// models/User.ts
import mongoose, { Document, Schema } from "mongoose";

// TypeScript interface for User model
export interface IUser extends Document {
    name: string;
    email: string;
    password: string;
    createdAt: Date;
    updatedAt: Date;

    // NEW — email verification / OTP
    emailVerified: boolean;
    emailOtpHash?: string | null;        // bcrypt hash of the OTP (selected manually)
    emailOtpExpiresAt?: Date | null;     // expiry for the OTP
    emailOtpAttemptCount: number;        // to rate-limit attempts
    emailOtpLastSentAt?: Date | null;    // cooldown for resend

    // Instance method for comparing passwords
    comparePassword(candidatePassword: string): Promise<boolean>;
}

// Define User Schema
const userSchema = new Schema<IUser>(
    {
        name: {
            type: String,
            required: [true, "Name is required"],
            trim: true,
            minlength: [2, "Name must be at least 2 characters"],
        },
        email: {
            type: String,
            required: [true, "Email is required"],
            unique: true,
            lowercase: true,
            match: [/^\S+@\S+\.\S+$/, "Please provide a valid email"],
            index: true,
        },
        password: {
            type: String,
            required: [true, "Password is required"],
            minlength: [6, "Password must be at least 6 characters"],
            select: false, // Exclude password field by default in queries
        },

        // ===== NEW FIELDS (OTP / verification) =====
        emailVerified: { type: Boolean, default: false },
        emailOtpHash: { type: String, default: null, select: false },
        emailOtpExpiresAt: { type: Date, default: null },
        emailOtpAttemptCount: { type: Number, default: 0 },
        emailOtpLastSentAt: { type: Date, default: null },
    },
    { timestamps: true } // createdAt / updatedAt
);

// Instance method to compare passwords using bcrypt
userSchema.methods.comparePassword = async function (
    candidatePassword: string
): Promise<boolean> {
    const bcrypt = await import("bcryptjs");
    // "password" is selected=false by default, but in places you call this method
    // ensure you've loaded it with .select("+password") if needed.
    return bcrypt.compare(candidatePassword, this.password);
};

// Export User model
const User = mongoose.model<IUser>("User", userSchema);
export default User;
