import "dotenv/config";
import express from "express";
import cors from "cors";
import mongoose from "mongoose";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

import userModel from "./Model/userModel.js";
import transporter from "./config/mail.js";
import connectDb from "./db/db.js";
import verifyToken from "./Middleware/auth.js";

const app = express();

app.use(express.json());
app.use(cors());

app.post("/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({
        message: "Name, email and password are required",
      });
    }

    const existingUser = await userModel.findOne({ email });

    if (existingUser) {
      return res.status(409).json({
        message: "User already exists",
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const verificationCode = Math.floor(
      100000 + Math.random() * 900000,
    ).toString();

    const verificationCodeExpires = new Date(Date.now() + 10 * 60 * 1000);

    const user = await userModel.create({
      name,
      email,
      password: hashedPassword,
      verificationCode,
      verificationCodeExpires,
    });

    await transporter.sendMail({
  from: `"Matrix |H|ub" <${process.env.EMAIL_USER}>`,
  to: email,
  subject: "Verify your email address",
  text: `Your verification code is ${verificationCode}. This code expires in 10 minutes.`,
  html: `
    <div style="font-family: Arial, sans-serif; padding: 20px;">
      <h2>Verify your email address</h2>

      <p>Hello ${name},</p>

      <p>
        Thanks for creating an account. Use the verification code below
        to verify your email address:
      </p>

      <h1>${verificationCode}</h1>

      <p>This code expires in 10 minutes.</p>

      <p>If you didn't create this account, you can ignore this email.</p>
    </div>
  `,
});

    console.log("EMAIL BEING SENT TO:", email);

    res.status(201).json({
      message: "Account created. Check your email for the verification code.",
      userId: user._id,
    });
  } catch (error) {
    console.log(error);

    res.status(500).json({
      message: error.message,
    });
  }
});

app.post("/verify-email", async (req, res) => {
  try {
    const { email, code } = req.body;

    const user = await userModel.findOne({ email });
    
    if (!user) {
        return res.status(404).json({
            message: "User not found",
        });
    }
    console.log("Code from user:", user.verificationCode);
    console.log("Code from request:", code);
    if (user.isVerified) {
      return res.status(400).json({
        message: "Email already verified",
      });
    }

    if (!user.verificationCode || user.verificationCode !== code) {
      return res.status(400).json({
        message: "Invalid verification code",
      });
    }

    if (
      !user.verificationCodeExpires ||
      user.verificationCodeExpires < new Date()
    ) {
      return res.status(400).json({
        message: "Verification code has expired",
      });
    }

    user.isVerified = true;
    user.verificationCode = undefined;
    user.verificationCodeExpires = undefined;

    await user.save();

    res.status(200).json({
      message: "Email verified successfully",
    });
  } catch (error) {
    console.log(error);

    res.status(500).json({
      message: error.message,
    });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = await userModel.findOne({ email });

    if (!user) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    if (!user.isVerified) {
      return res.status(403).json({
        message: "Please verify your email first",
      });
    }

    const isMatched = await bcrypt.compare(password, user.password);

    if (!isMatched) {
      return res.status(401).json({
        message: "Invalid password",
      });
    }

    const token = jwt.sign(
      {
        id: user._id,
        email: user.email,
        isAdmin: user.isAdmin,
      },
      process.env.JWT_SECRET,
      {
        expiresIn: "1d",
      },
    );

    res.status(200).json({
      message: "Login successful",
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        isAdmin: user.isAdmin,
      },
      token,
    });
  } catch (error) {
    console.log(error);
    res.status(500).json({
      message: error.message,
    });
  }
});


app.post("/resend-code", async (req, res) => {
  try {
    const { email } = req.body;

    const user = await userModel.findOne({ email });

    if (!user) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    if (user.isVerified) {
      return res.status(400).json({
        message: "Email is already verified",
      });
    }

    const verificationCode = Math.floor(
      100000 + Math.random() * 900000
    ).toString();

    user.verificationCode = verificationCode;

    user.verificationCodeExpires = new Date(
      Date.now() + 10 * 60 * 1000
    );

    await user.save();

    await transporter.sendMail({
      from: `"Your App Name" <${process.env.EMAIL_USER}>`,
      to: email,
      subject: "New verification code",
      html: `
        <h2>Email Verification</h2>

        <p>Hello ${user.name},</p>

        <p>Your new verification code is:</p>

        <h1>${verificationCode}</h1>

        <p>This code expires in 10 minutes.</p>

        <p>If you didn't request this code, you can ignore this email.</p>
      `,
    });

    res.status(200).json({
      message: "New verification code sent",
    });

  } catch (error) {
    console.log(error);

    res.status(500).json({
      message: error.message,
    });
  }
});

app.post("/forgot-password", async (req, res) => {
  try {
    const { email } = req.body;

    const user = await userModel.findOne({ email });

    if (!user) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    const resetCode = Math.floor(100000 + Math.random() * 900000).toString();

    user.resetCode = resetCode;
    user.resetCodeExpires = new Date(Date.now() + 10 * 60 * 1000);

    await user.save();

    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: email,
      subject: "Password Reset Code",
      html: `
        <h2>Password Reset</h2>
        <p>Your password reset code is:</p>
        <h1>${resetCode}</h1>
        <p>This code expires in 10 minutes.</p>
      `,
    });

    res.status(200).json({
      message: "Password reset code sent to your email",
    });
  } catch (error) {
    console.log(error);

    res.status(500).json({
      message: error.message,
    });
  }
});

app.post("/reset-password", async (req, res) => {
  try {
    const { email, code, newPassword } = req.body;

    const user = await userModel.findOne({ email });

    if (!user) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    if (!user.resetCode || user.resetCode !== code) {
      return res.status(400).json({
        message: "Invalid reset code",
      });
    }

    if (!user.resetCodeExpires || user.resetCodeExpires < new Date()) {
      return res.status(400).json({
        message: "Reset code has expired",
      });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);

    user.password = hashedPassword;
    user.resetCode = undefined;
    user.resetCodeExpires = undefined;

    await user.save();

    res.status(200).json({
      message: "Password reset successfully",
    });
  } catch (error) {
    console.log(error);

    res.status(500).json({
      message: error.message,
    });
  }
});

app.get("/profile", verifyToken, async (req, res) => {
  try {
    const user = await userModel.findById(req.user.id).select("-password");

    if (!user) {
      return res.status(404).json({
        message: "User not found",
      });
    }

    res.status(200).json({
      message: "Profile found",
      user,
    });
  } catch (error) {
    res.status(500).json({
      message: error.message,
    });
  }
});

connectDb();
app.listen(5000, () => {
  console.log("server running on http://localhost:5000");
});
