require("dotenv").config();
const express = require("express");
const axios = require("axios");

const app = express();
app.use(express.json());

// ---------------- MOCK DB ----------------
const db = {
  users: {
    data: {},
    async update({ where, data }) {
      if (!this.data[where.id]) this.data[where.id] = {};
      this.data[where.id] = { ...this.data[where.id], ...data };
      console.log("DB:", this.data);
    },
    async find(id) {
      return this.data[id];
    },
  },
};

// ---------------- CONFIG ----------------
const SANDBOX_BASE = "https://api.sandbox.co.in";

// ---------------- TOKEN CACHE ----------------
let accessToken = null;
let tokenExpiry = null;

// ---------------- HELPERS ----------------
function formatDOB(dob) {
  if (!dob) return null;

  // Aadhaar gives DD-MM-YYYY → convert to DD/MM/YYYY
  if (dob.includes("-")) {
    const [day, month, year] = dob.split("-");
    return `${day}/${month}/${year}`;
  }

  return dob;
}

// ---------------- GET TOKEN ----------------
async function getAccessToken() {
  if (accessToken && tokenExpiry && Date.now() < tokenExpiry) {
    return accessToken;
  }

  const response = await axios.post(
    `${SANDBOX_BASE}/authenticate`,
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

  accessToken = response.data.data.access_token;
  tokenExpiry = Date.now() + 9 * 60 * 1000;

  return accessToken;
}

// ---------------- 1. START ----------------
app.post("/api/kyc/start", async (req, res) => {
  const { userId, pan, aadhaar } = req.body;

  if (!userId || !pan || !aadhaar) {
    return res.status(400).json({ error: "userId, PAN, Aadhaar required" });
  }

  await db.users.update({
    where: { id: userId },
    data: { pan, aadhaar, status: "started" },
  });

  res.json({
    message: "KYC started. Proceed to Aadhaar OTP",
  });
});

// ---------------- 2. SEND OTP ----------------
app.post("/api/kyc/aadhaar/otp", async (req, res) => {
  const { userId } = req.body;

  try {
    const user = await db.users.find(userId);

    const token = await getAccessToken();

    const response = await axios.post(
      `${SANDBOX_BASE}/kyc/aadhaar/okyc/otp`,
      {
        "@entity": "in.co.sandbox.kyc.aadhaar.okyc.otp.request",
        aadhaar_number: user.aadhaar,
        consent: "y",
        reason: "KYC verification",
      },
      {
        headers: {
          Authorization: token,
          "x-api-key": process.env.SANDBOX_API_KEY,
        },
      }
    );

    const referenceId = response.data.data.reference_id;

    await db.users.update({
      where: { id: userId },
      data: { referenceId },
    });

    res.json({
      message: "OTP sent",
      referenceId,
    });

  } catch (err) {
    console.error(err.response?.data);
    res.status(500).json({ error: "OTP failed" });
  }
});

// ---------------- 3. VERIFY OTP + COMPLETE KYC ----------------
app.post("/api/kyc/aadhaar/verify", async (req, res) => {
  const { userId, otp } = req.body;

  try {
    const user = await db.users.find(userId);

    const token = await getAccessToken();

    // 🔥 Aadhaar Verify
    const aadhaarRes = await axios.post(
      `${SANDBOX_BASE}/kyc/aadhaar/okyc/otp/verify`,
      {
        "@entity": "in.co.sandbox.kyc.aadhaar.okyc.request",
        reference_id: String(user.referenceId),
        otp: String(otp),
      },
      {
        headers: {
          Authorization: token,
          "x-api-key": process.env.SANDBOX_API_KEY,
        },
      }
    );

    const aadhaarData = aadhaarRes.data.data;

    const fullName = aadhaarData.name;
    const dob = formatDOB(aadhaarData.date_of_birth);

    // 🔥 PAN VERIFY
    let panVerified = false;
    let panResult = null;

    try {
      const panRes = await axios.post(
        `${SANDBOX_BASE}/kyc/pan/verify`,
        {
          "@entity": "in.co.sandbox.kyc.pan_verification.request",
          pan: user.pan,
          name_as_per_pan: fullName,
          date_of_birth: dob,
          consent: "Y",
          reason: "KYC verification",
        },
        {
          headers: {
            Authorization: token,
            "x-api-key": process.env.SANDBOX_API_KEY,
          },
        }
      );

      panResult = panRes.data;
      panVerified = true;

    } catch (err) {
      console.error("PAN failed:", err.response?.data);
    }

    // 🔥 SAVE FINAL
    await db.users.update({
      where: { id: userId },
      data: {
        fullName,
        dob,
        address: aadhaarData.full_address,
        panVerified,
        kycComplete: panVerified,
      },
    });

    res.json({
      message: "KYC completed",
      panVerified,
      name: fullName,
    });

  } catch (err) {
    console.error(err.response?.data);
    res.status(500).json({ error: "Verification failed" });
  }
});

// ---------------- STATUS ----------------
app.get("/api/kyc/status/:userId", async (req, res) => {
  const user = await db.users.find(req.params.userId);

  res.json(user || {});
});

// ---------------- SERVER ----------------
app.listen(process.env.PORT, () => {
  console.log("🚀 Server running");
});