require("dotenv").config();
const express = require("express");
const crypto = require("crypto");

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

// ---------------- 1. CREATE SESSION ----------------
app.post("/api/verify", async (req, res) => {
  const { userId } = req.body;

  try {
    const response = await fetch(
      "https://verification.didit.me/v3/session/",
      {
        method: "POST",
        headers: {
          "x-api-key": process.env.DIDIT_API_KEY,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          workflow_id: process.env.DIDIT_WORKFLOW_ID,
          callback: `${process.env.APP_URL}/verification-complete`,
          vendor_data: userId,
        }),
      }
    );

    const session = await response.json();

    // 🔍 DEBUG (important for now)
    console.log("Didit response:", session);

    // ✅ Handle both cases
    let verificationUrl = session.url;

    if (!verificationUrl && session.session_token) {
      verificationUrl = `https://verification.didit.me/session/token=${session.session_token}`;
    }

    // ❌ If still missing → configuration issue
    if (!verificationUrl) {
      return res.status(400).json({
        error: "Verification URL not received",
        diditResponse: session,
      });
    }

    await db.users.update({
      where: { id: userId },
      data: {
        verificationSessionId: session.session_id,
        status: "initiated",
      },
    });

    res.json({
      message: "Session created",
      verificationUrl,
      sessionId: session.session_id,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Failed to create session" });
  }
});

// ---------------- 2. CALLBACK (NO FRONTEND) ----------------
app.get("/verification-complete", async (req, res) => {
  const { verificationSessionId } = req.query;

  try {
    if (!verificationSessionId) {
      return res.status(400).json({ error: "Missing session_id" });
    }

    const response = await fetch(
      `https://verification.didit.me/v3/session/${verificationSessionId}/decision/`,
      {
        method: "GET",
        headers: {
          "x-api-key": process.env.DIDIT_API_KEY,
          "Accept": "application/json",
        },
      }
    );

    // ✅ SAFE PARSE (prevents crash)
    const text = await response.text();

    let session;
    try {
      session = JSON.parse(text);
    } catch (err) {
      console.error("❌ Didit returned HTML instead of JSON:");
      console.error(text.substring(0, 300));

      return res.status(500).json({
        error: "Didit returned invalid response (not JSON)",
        preview: text.substring(0, 200),
      });
    }

    // ✅ Update DB
    await db.users.update({
      where: { id: session.vendor_data },
      data: {
        status: session.status,
        callbackReceived: true,
      },
    });

    // ✅ Return response (no frontend redirect)
    return res.json({
      message: "Callback processed successfully",
      sessionId: session.session_id,
      status: session.status,
      userId: session.vendor_data,
      fullName:session.id_verifications[0].full_name,
      dateOfBirth:session.id_verifications[0].date_of_birth

    });

  } catch (err) {
    console.error("❌ Callback error:", err);

    return res.status(500).json({
      error: "Callback failed",
      message: err.message,
    });
  }
});

// ---------------- 3. WEBHOOK (MAIN SOURCE) ----------------
app.post(
  "/api/webhook",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    try {
      const signature = req.headers["x-signature-v2"];
      const timestamp = req.headers["x-timestamp"];

      if (
        !verifyWebhook(
          req.body,
          signature,
          timestamp,
          process.env.DIDIT_WEBHOOK_SECRET
        )
      ) {
        return res.status(401).json({ error: "Invalid signature" });
      }

      const payload = JSON.parse(req.body.toString());

      console.log("Webhook:", payload);

      await db.users.update({
        where: { id: payload.vendor_data },
        data: {
          status: payload.status,
          webhookReceived: true,
          verifiedAt:
            payload.status === "Approved" ? new Date() : null,
        },
      });

      res.json({ received: true });
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: "Webhook error" });
    }
  }
);

// ---------------- 4. STATUS CHECK API ----------------
app.get("/api/status/:userId", async (req, res) => {
  const user = await db.users.find(req.params.userId);

  if (!user) {
    return res.status(404).json({ error: "User not found" });
  }

  res.json({
    userId: req.params.userId,
    status: user.status || "unknown",
    verificationSessionId: user.verificationSessionId,
    webhookReceived: user.webhookReceived || false,
    callbackReceived: user.callbackReceived || false,
  });
});

// ---------------- 5. VERIFY SIGNATURE ----------------
function verifyWebhook(body, signature, timestamp, secret) {
  try {
    const payload = `${timestamp}.${body}`;

    const expected = crypto
      .createHmac("sha256", secret)
      .update(payload)
      .digest("hex");

    return expected === signature;
  } catch (err) {
    console.error("Signature verification failed:", err);
    return false;
  }
}

// ---------------- SERVER ----------------
app.listen(3000, () => console.log("Backend running on 3000"));