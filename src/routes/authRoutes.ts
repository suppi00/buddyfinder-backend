import { Router } from "express";
import { body } from "express-validator";
import { signup, login, getProfile, verifyOtp, resendOtp, logout } from "../controllers/authController";
import { protect } from "../middlewares/authMiddleware";

const router = Router();

router.post(
  "/signup",
  [body("name").notEmpty(), body("email").isEmail(), body("password").isLength({ min: 6 })],
  signup
);

router.post("/login", [body("email").isEmail(), body("password").notEmpty()], login);

router.post("/verify-otp", [body("email").isEmail(), body("otp").isLength({ min: 4 })], verifyOtp);

router.post("/resend-otp", [body("email").isEmail()], resendOtp);

router.get("/profile", protect, getProfile);
router.post("/logout", protect, logout);       // protected (optional)


export default router;
