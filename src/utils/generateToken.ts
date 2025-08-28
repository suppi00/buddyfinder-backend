import jwt from "jsonwebtoken";

// Generate JWT for a given user ID
const generateToken = (id: string): string => {
    return jwt.sign({ id }, process.env.JWT_SECRET!, { expiresIn: "7d" });
};

export default generateToken;
