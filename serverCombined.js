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
const DIDIT_BASE = "https://verification.didit.me/v3";

// ---------------- TOKEN CACHE ----------------
let accessToken = null;
let tokenExpiry = null;

function formatDOB(dob) {
  if (!dob) return null;

  // If already in correct format → return as is
  if (dob.includes("/")) return dob;

  // Convert YYYY-MM-DD → DD/MM/YYYY
  const [year, month, day] = dob.split("-");
  return `${day}/${month}/${year}`;
}

// ---------------- GET SANDBOX TOKEN ----------------
async function getAccessToken() {
  try {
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

    console.log("✅ New Sandbox token generated");

    return accessToken;
  } catch (err) {
    console.error("❌ Auth error:", err.response?.data || err.message);
    throw new Error("Sandbox authentication failed");
  }
}

// ---------------- 1. START KYC ----------------
app.post("/api/kyc/start", async (req, res) => {
  const { userId, pan } = req.body;

  if (!userId || !pan) {
    return res.status(400).json({ error: "userId and PAN required" });
  }

  try {
    // Save PAN
    await db.users.update({
      where: { id: userId },
      data: {
        pan,
        status: "started",
      },
    });

    // Create Didit session
    const response = await axios.post(
      `${DIDIT_BASE}/session/`,
      {
        workflow_id: process.env.DIDIT_WORKFLOW_ID,
        callback: `${process.env.APP_URL}/verification-complete`,
        vendor_data: userId,
      },
      {
        headers: {
          "x-api-key": process.env.DIDIT_API_KEY,
          "Content-Type": "application/json",
        },
      }
    );

    const session = response.data;

    let verificationUrl = session.url;

    if (!verificationUrl && session.session_token) {
      verificationUrl = `https://verification.didit.me/session/token=${session.session_token}`;
    }

    await db.users.update({
      where: { id: userId },
      data: {
        verificationSessionId: session.session_id,
        diditStatus: "initiated",
      },
    });

    res.json({
      message: "KYC started",
      verificationUrl,
    });

  } catch (err) {
    console.error("❌ Didit start error:", err.response?.data || err.message);
    res.status(500).json({ error: "Failed to start KYC" });
  }
});

// ---------------- 2. DIDIT CALLBACK ----------------
app.get("/verification-complete", async (req, res) => {
  const { verificationSessionId } = req.query;

  try {
    const response = await axios.get(
      `${DIDIT_BASE}/session/${verificationSessionId}/decision/`,
      {
        headers: {
          "x-api-key": process.env.DIDIT_API_KEY,
          Accept: "application/json",
        },
      }
    );

    const session = response.data;

    const userId = session.vendor_data;
    const fullName = session.id_verifications?.[0]?.full_name;
    const rawDob = session.id_verifications?.[0]?.date_of_birth;
    const dob = formatDOB(rawDob);

    const user = await db.users.find(userId);
    const pan = user?.pan;

    let panResult = null;
    let panVerified = false;

    // ---------------- PAN VERIFY ----------------
    if (pan && fullName && dob) {
      try {
        const token = await getAccessToken();

        const panRes = await axios.post(
          `${SANDBOX_BASE}/kyc/pan/verify`,
          {
            "@entity": "in.co.sandbox.kyc.pan_verification.request",
            pan,
            name_as_per_pan: fullName,
            date_of_birth: dob,
            consent: "Y",
            reason: "KYC verification",
          },
          {
            headers: {
              Authorization: token,
              "x-api-key": process.env.SANDBOX_API_KEY,
              "Content-Type": "application/json",
            },
          }
        );

        panResult = panRes.data;
        panVerified = true;

      } catch (err) {
        console.error("❌ PAN verify failed:", err.response?.data);
      }
    }

    // ---------------- SAVE ----------------
    await db.users.update({
      where: { id: userId },
      data: {
        diditStatus: session.status,
        fullName,
        dob,
        panVerificationResult: panResult,
        panVerified,
        kycComplete: panVerified && session.status === "Approved",
      },
    });

    res.json({
      message: "KYC completed",
      diditStatus: session.status,
      panVerified,
    });

  } catch (err) {
    console.error("❌ Callback error:", err.response?.data || err.message);
    res.status(500).json({ error: "Callback failed" });
  }
});

// ---------------- 3. STATUS ----------------
app.get("/api/kyc/status/:userId", async (req, res) => {
  const user = await db.users.find(req.params.userId);

  if (!user) {
    return res.status(404).json({ error: "User not found" });
  }

  res.json({
    userId: req.params.userId,
    pan: user.pan,
    panVerified: user.panVerified || false,
    diditStatus: user.diditStatus || "not_started",
    fullName: user.fullName,
    dob: user.dob,
    kycComplete: user.kycComplete || false,
  });
});

// ---------------- SERVER ----------------
app.listen(process.env.PORT, () => {
  console.log(`🚀 Server running on port ${process.env.PORT}`);
});