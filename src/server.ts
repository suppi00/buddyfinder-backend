import express from "express";
import dotenv from "dotenv";
import 'dotenv/config';

import connectDB from "./config/db";
import authRoutes from "./routes/authRoutes";
import cors from "cors";

dotenv.config(); // Load environment variables
connectDB(); // Connect to MongoDB

const app = express();

// Middlewares
app.use(cors());
app.use(express.json());

// Routes
app.use("/api/auth", authRoutes);

// Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
