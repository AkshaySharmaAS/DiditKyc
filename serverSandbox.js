require("dotenv").config();
const express = require("express");
const axios = require("axios");

const app = express();
app.use(express.json());

// ---------------- CONFIG ----------------
const BASE_URL = "https://api.sandbox.co.in";

let accessToken = null;
let tokenExpiry = null;

// ---------------- 1. GET ACCESS TOKEN ----------------
async function getAccessToken() {
  try {
    // If token exists and not expired → reuse
    if (accessToken && tokenExpiry && Date.now() < tokenExpiry) {
      return accessToken;
    }

    const response = await axios.post(
      `${BASE_URL}/authenticate`,
      {},
      {
        headers: {
          "x-api-key": process.env.SANDBOX_API_KEY,
          "x-api-secret": process.env.SANDBOX_API_SECRET,
          "x-api-version": "1.0.0",
          "Content-Type": "application/json",
        },
      }
    );

    const token = response.data.data.access_token;

    // ⏳ Assume 10 min expiry (safe buffer)
    accessToken = token;
    tokenExpiry = Date.now() + 9 * 60 * 1000;

    console.log("✅ New access token generated");

    return token;

  } catch (err) {
    console.error("❌ Auth error:", err.response?.data || err.message);
    throw new Error("Failed to authenticate with Sandbox");
  }
}

// ---------------- 2. PAN VERIFICATION ----------------
app.post("/api/kyc/pan", async (req, res) => {
  const { pan, name, dob } = req.body;

  try {
    const token = await getAccessToken();

    const response = await axios.post(
      `${BASE_URL}/kyc/pan/verify`,
      {
        "@entity": "in.co.sandbox.kyc.pan_verification.request",
        pan: pan,
        name_as_per_pan: name,
        date_of_birth: dob, // format: DD/MM/YYYY
        consent: "Y",
        reason: "Customer onboarding",
      },
      {
        headers: {
          Authorization: token, // ⚠️ NO "Bearer"
          "x-api-key": process.env.SANDBOX_API_KEY,
          "Content-Type": "application/json",
        },
      }
    );

    res.json({
      message: "PAN verified successfully",
      data: response.data,
    });

  } catch (err) {
    console.error("❌ PAN error:", err.response?.data || err.message);

    res.status(400).json({
      error: "PAN verification failed",
      details: err.response?.data || err.message,
    });
  }
});

// ---------------- 3. HEALTH CHECK ----------------
app.get("/", (req, res) => {
  res.send("Sandbox PAN KYC API running 🚀");
});

// ---------------- SERVER ----------------
app.listen(process.env.PORT, () => {
  console.log(`Server running on port ${process.env.PORT}`);
});