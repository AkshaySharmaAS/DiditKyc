const express = require("express");
const axios = require("axios");
const dotenv = require("dotenv");
const { XMLParser } = require("fast-xml-parser");
const cors = require("cors");

dotenv.config();

const app = express();
app.use(express.json());
app.use(cors({
  origin: ["http://localhost:5500", "http://127.0.0.1:5500", "http://localhost:3000"],
}));

// Serve kyc.html directly from Express — no separate Python server needed

// ─────────────────────────────────────────────
// CONFIG
// ─────────────────────────────────────────────
const SANDBOX_BASE_URL = "https://api.sandbox.co.in";
const { SANDBOX_API_KEY, SANDBOX_API_SECRET, PORT = 3000 } = process.env;

let cachedToken = null;
let tokenExpiresAt = 0;

// ─────────────────────────────────────────────
// AUTH
// ─────────────────────────────────────────────
async function getAccessToken() {
  const now = Date.now();
  if (cachedToken && now < tokenExpiresAt - 30_000) return cachedToken;

  const response = await axios.post(
    `${SANDBOX_BASE_URL}/authenticate`,
    {},
    {
      headers: {
        "x-api-key": SANDBOX_API_KEY,
        "x-api-secret": SANDBOX_API_SECRET,
        "x-api-version": "2.0",
        "Content-Type": "application/json",
      },
    }
  );

  const token = response.data?.access_token;
  if (!token) throw new Error("No access_token returned");
  cachedToken = token;
  tokenExpiresAt = now + 5 * 60 * 1000;
  console.log("✅ Token refreshed");
  return token;
}

async function callSandbox(method, path, body = null, extraHeaders = {}) {
  const attempt = async () => {
    const token = await getAccessToken();
    const headers = {
      Authorization: token,
      "x-api-key": SANDBOX_API_KEY,
      ...extraHeaders,
      ...(body ? { "Content-Type": "application/json" } : {}),
    };
    const config = { method, url: `${SANDBOX_BASE_URL}${path}`, headers };
    if (body) config.data = body;
    return axios(config);
  };

  try {
    const res = await attempt();
    return { success: true, data: res.data };
  } catch (err) {
    if (err.response?.status === 401) {
      cachedToken = null;
      tokenExpiresAt = 0;
      try {
        const res = await attempt();
        return { success: true, data: res.data };
      } catch (retryErr) {
        return { success: false, error: retryErr.response?.data || retryErr.message, status: retryErr.response?.status };
      }
    }
    return { success: false, error: err.response?.data || err.message, status: err.response?.status };
  }
}

// ─────────────────────────────────────────────
// XML PARSER: Aadhaar XML → structured JSON
//
// DigiLocker returns Aadhaar as a signed XML.
// The root element is <Certificate> with a <CertificateData>
// containing a <KycRes> with all the KYC fields.
// ─────────────────────────────────────────────
function parseAadhaarXml(xmlString) {
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: "",
    parseAttributeValue: true,
  });

  const parsed = parser.parse(xmlString);

  // Aadhaar XML structure:
  // Certificate > CertificateData > KycRes > UidData > Poi (personal info) + Poa (address) + Pht (photo)
  const kycRes =
    parsed?.Certificate?.CertificateData?.KycRes ||
    parsed?.KycRes ||
    parsed?.OfflinePaperlessKyc || // alternate root for offline XML
    null;

  if (!kycRes) {
    // Try alternate Aadhaar XML format
    const aadhaarData = parsed?.AadhaarCard || parsed?.Certificate || parsed;
    return { raw_parsed: aadhaarData, format: "unknown" };
  }

  const uidData = kycRes?.UidData || kycRes;
  const poi = uidData?.Poi || {}; // Proof of Identity
  const poa = uidData?.Poa || {}; // Proof of Address
  const pht = uidData?.Pht || null; // Photo (base64)

  return {
    format: "aadhaar_kyc_xml",
    identity: {
      name: poi.name || poi.n || null,
      date_of_birth: poi.dob || poi.yob || null,
      gender: poi.gender || poi.g || null,
      masked_aadhaar: uidData?.uid || null,
    },
    address: {
      house: poa.house || poa.co || null,
      street: poa.street || poa.loc || null,
      landmark: poa.landmark || null,
      vtc: poa.vtc || null,         // village/town/city
      district: poa.dist || null,
      state: poa.state || null,
      pincode: poa.pc || null,
      country: poa.country || "India",
      full_address: [
        poa.house || poa.co,
        poa.street || poa.loc,
        poa.landmark,
        poa.vtc,
        poa.dist,
        poa.state,
        poa.pc,
      ]
        .filter(Boolean)
        .join(", "),
    },
    photo_base64: pht ? `data:image/jpeg;base64,${pht}` : null,
  };
}


// ─────────────────────────────────────────────
// XML PARSER: PAN XML → structured JSON
//
// PAN XML from DigiLocker has this structure:
// Certificate > CertificateData > IssuedDocument > ... > PAN data
// ─────────────────────────────────────────────
function parsePanXml(xmlString) {
  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: "@_",
    parseAttributeValue: true,
    allowBooleanAttributes: true,
  });

  const parsed = parser.parse(xmlString);
  const cert   = parsed?.Certificate || {};

  // ── Exact paths confirmed from DigiLocker PAN XML structure ──
  // Certificate.IssuedTo.Person holds the person details
  const person = cert?.IssuedTo?.Person || {};

  // Certificate.CertificateData.PAN holds the PAN number
  const panNode = cert?.CertificateData?.PAN || {};

  // PAN number: prefer CertificateData.PAN.@_num, fallback to Certificate.@_number
  const pan_number =
    panNode?.["@_num"] ||
    cert?.["@_number"] ||
    null;

  // Person details — all stored as XML attributes on <Person ...>
  const name         = person?.["@_name"]        || null;
  const dob          = person?.["@_dob"]         || null;
  const gender       = person?.["@_gender"]      || null;
  // @_swd = "Son/Wife/Daughter of" — father/spouse name
  const father_name  = person?.["@_swd"]         || null;

  // Status: Certificate @_status "A" = active
  const statusRaw    = cert?.["@_status"]        || "A";
  const status       = statusRaw === "A" ? "active" : statusRaw === "I" ? "inactive" : statusRaw;

  return {
    format: "pan_xml",
    pan: {
      pan_number,
      name,
      father_name,
      date_of_birth: dob,
      gender,
      status,
    },
  };
}

// ─────────────────────────────────────────────
// KYC VALIDATOR
// Checks extracted data for completeness
// ─────────────────────────────────────────────
function validateKycData(parsed) {
  const checks = {
    has_name: !!parsed?.identity?.name,
    has_dob: !!parsed?.identity?.date_of_birth,
    has_gender: !!parsed?.identity?.gender,
    has_address: !!parsed?.address?.full_address,
    has_state: !!parsed?.address?.state,
    has_pincode: !!parsed?.address?.pincode,
    has_photo: !!parsed?.photo_base64,
  };

  const passed = Object.values(checks).filter(Boolean).length;
  const total = Object.keys(checks).length;

  return {
    checks,
    score: passed,
    total,
    percent: Math.round((passed / total) * 100),
    kyc_complete: passed >= 5, // name + dob + gender + address + state minimum
  };
}

// ══════════════════════════════════════════════
// MIDDLEWARE
// ══════════════════════════════════════════════
app.use((req, res, next) => {
  if (!SANDBOX_API_KEY || !SANDBOX_API_SECRET) {
    return res.status(500).json({ error: "Missing Sandbox credentials in .env" });
  }
  next();
});

// ══════════════════════════════════════════════
// GET /health
// ══════════════════════════════════════════════
app.get("/health", (req, res) => {
  const tokenValid = cachedToken && Date.now() < tokenExpiresAt;
  res.json({
    status: "ok",
    timestamp: new Date().toISOString(),
    sandbox_token_cached: !!tokenValid,
    token_expires_in_seconds: tokenValid ? Math.round((tokenExpiresAt - Date.now()) / 1000) : 0,
  });
});

// ══════════════════════════════════════════════
// POST /digilocker/verify-user
// Headers: x-api-key, Authorization, x-api-version
// ══════════════════════════════════════════════
app.post("/digilocker/verify-user", async (req, res) => {
  const { aadhaar_number, mobile } = req.body;

  if (!aadhaar_number && !mobile)
    return res.status(400).json({ error: "At least one of 'aadhaar_number' or 'mobile' is required." });
  if (aadhaar_number && !/^\d{12}$/.test(aadhaar_number))
    return res.status(400).json({ error: "aadhaar_number must be 12 digits." });
  if (mobile && !/^\d{10}$/.test(mobile))
    return res.status(400).json({ error: "mobile must be 10 digits." });

  const result = await callSandbox(
    "POST",
    "/kyc/digilocker/user/verify",
    {
      "@entity": "in.co.sandbox.kyc.digilocker.user.verification.request",
      ...(aadhaar_number && { aadhaar_number }),
      ...(mobile && { mobile }),
    },
    { "x-api-version": "2.0" }
  );

  if (!result.success)
    return res.status(result.status || 500).json({ error: "Sandbox API error", details: result.error });

  return res.json({
    user_exists: result.data?.data?.user_exists ?? null,
    transaction_id: result.data?.transaction_id,
  });
});

// ══════════════════════════════════════════════
// POST /digilocker/initiate
// Headers: Authorization, x-api-key (NO x-api-version)
// ══════════════════════════════════════════════
app.post("/digilocker/initiate", async (req, res) => {
  const { redirect_url, doc_types, flow = "signin" } = req.body;

  if (!redirect_url)
    return res.status(400).json({ error: "redirect_url is required." });
  if (!doc_types || !Array.isArray(doc_types) || doc_types.length === 0)
    return res.status(400).json({ error: "doc_types array is required. e.g. ['aadhaar', 'pan']" });

  const validDocTypes = ["aadhaar", "pan", "driving_license"];
  const invalid = doc_types.filter((d) => !validDocTypes.includes(d));
  if (invalid.length)
    return res.status(400).json({ error: `Invalid doc_types: ${invalid.join(", ")}` });

  const result = await callSandbox("POST", "/kyc/digilocker/sessions/init", {
    "@entity": "in.co.sandbox.kyc.digilocker.session.request",
    flow,
    doc_types,
    redirect_url,
  });

  if (!result.success)
    return res.status(result.status || 500).json({ error: "Sandbox API error", details: result.error });

  return res.json({
    session_id: result.data?.data?.session_id,
    authorization_url: result.data?.data?.authorization_url,
    transaction_id: result.data?.transaction_id,
  });
});

// ══════════════════════════════════════════════
// GET /digilocker/session/:session_id/status
// Headers: Authorization, x-api-key (NO x-api-version)
// ══════════════════════════════════════════════
app.get("/digilocker/session/:session_id/status", async (req, res) => {
  const { session_id } = req.params;

  const result = await callSandbox("GET", `/kyc/digilocker/sessions/${session_id}/status`);

  if (!result.success)
    return res.status(result.status || 500).json({ error: "Sandbox API error", details: result.error });

  const status = result.data?.data?.status;
  return res.json({
    session_id,
    status,
    consent_granted: status === "consent_granted" || status === "succeeded",
  });
});

// ══════════════════════════════════════════════
// GET /digilocker/session/:session_id/profile
// Headers: x-api-key, Authorization, x-api-version
// ══════════════════════════════════════════════
app.get("/digilocker/session/:session_id/profile", async (req, res) => {
  const { session_id } = req.params;

  const result = await callSandbox(
    "GET",
    `/kyc/digilocker/sessions/${session_id}/user/profile`,
    null,
    { "x-api-version": "2.0" }
  );

  if (!result.success)
    return res.status(result.status || 500).json({ error: "Sandbox API error", details: result.error });

  const profile = result.data?.data;
  return res.json({
    session_id,
    profile: {
      name: profile?.name,
      date_of_birth: profile?.date_of_birth,
      mobile: profile?.mobile,
      gender: profile?.gender,
      email: profile?.email,
      eaadhaar: profile?.eaadhaar,
    },
    transaction_id: result.data?.transaction_id,
  });
});

// ══════════════════════════════════════════════
// GET /digilocker/session/:session_id/document/:doc_type
// Headers: Authorization, x-api-key (NO x-api-version)
// Returns raw signed S3 URL
// ══════════════════════════════════════════════
app.get("/digilocker/session/:session_id/document/:doc_type", async (req, res) => {
  const { session_id, doc_type } = req.params;

  const validDocTypes = ["aadhaar", "pan", "driving_license"];
  if (!validDocTypes.includes(doc_type))
    return res.status(400).json({ error: `Invalid doc_type. Allowed: ${validDocTypes.join(", ")}` });

  const result = await callSandbox(
    "GET",
    `/kyc/digilocker/sessions/${session_id}/documents/${doc_type}`
  );

  if (!result.success)
    return res.status(result.status || 500).json({ error: "Sandbox API error", details: result.error });

  const files = result.data?.data?.files || [];
  return res.json({
    session_id,
    doc_type,
    files: files.map((f) => ({
      url: f.url,
      size: f.size,
      description: f.metadata?.description,
      issuer: f.metadata?.issuer,
      content_type: f.metadata?.ContentType,
      last_modified: f.metadata?.LastModified,
    })),
    transaction_id: result.data?.transaction_id,
  });
});

// ══════════════════════════════════════════════
// POST /digilocker/session/:session_id/kyc/verify
//
// THE MAIN KYC ENDPOINT — does everything:
//   1. Fetches the Aadhaar document URL from Sandbox
//   2. Downloads the actual XML from S3
//   3. Parses the XML into structured JSON
//   4. Validates completeness
//   5. Returns a full KYC result
//
// Also fetches user profile for cross-checking.
// ══════════════════════════════════════════════
app.post("/digilocker/session/:session_id/kyc/verify", async (req, res) => {
  const { session_id } = req.params;

  try {
    // ── Fetch Aadhaar + PAN + Profile in parallel ──
    console.log(`[KYC] Fetching Aadhaar, PAN and profile for session ${session_id}`);
    const [aadhaarResult, panResult, profileResult] = await Promise.all([
      callSandbox("GET", `/kyc/digilocker/sessions/${session_id}/documents/aadhaar`),
      callSandbox("GET", `/kyc/digilocker/sessions/${session_id}/documents/pan`),
      callSandbox("GET", `/kyc/digilocker/sessions/${session_id}/user/profile`, null, { "x-api-version": "2.0" }),
    ]);

    // ── Aadhaar ──
    if (!aadhaarResult.success) {
      return res.status(aadhaarResult.status || 500).json({
        error: "Failed to fetch Aadhaar document",
        details: aadhaarResult.error,
      });
    }

    const aadhaarFiles = aadhaarResult.data?.data?.files || [];
    if (aadhaarFiles.length === 0) {
      return res.status(404).json({ error: "No Aadhaar document found. Ensure consent was granted." });
    }

    const aadhaarXmlFile = aadhaarFiles.find((f) => f.metadata?.ContentType === "application/xml") || aadhaarFiles[0];
    console.log(`[KYC] Downloading Aadhaar XML...`);
    const aadhaarXml = await axios.get(aadhaarXmlFile.url, { responseType: "text" });
    const parsedAadhaar = parseAadhaarXml(aadhaarXml.data);

    // ── PAN ──
    let parsedPan = null;
    let panError = null;

    console.log("[KYC] PAN result success:", panResult.success);
    console.log("[KYC] PAN raw response:", JSON.stringify(panResult.data || panResult.error, null, 2));

    if (panResult.success) {
      const panFiles = panResult.data?.data?.files || [];
      console.log("[KYC] PAN files count:", panFiles.length);

      if (panFiles.length > 0) {
        console.log("[KYC] PAN file metadata:", JSON.stringify(panFiles[0]?.metadata));
        const panXmlFile = panFiles.find((f) => f.metadata?.ContentType === "application/xml") || panFiles[0];
        try {
          console.log("[KYC] Downloading PAN XML from:", panXmlFile.url?.substring(0, 80) + "...");
          const panXml = await axios.get(panXmlFile.url, { responseType: "text", timeout: 15000 });
          console.log("[KYC] PAN XML downloaded, length:", panXml.data?.length);
          console.log("[KYC] PAN XML preview:", panXml.data?.substring(0, 300));
          parsedPan = parsePanXml(panXml.data);
          console.log("[KYC] PAN parsed:", JSON.stringify(parsedPan));
        } catch (e) {
          panError = "PAN XML download/parse failed: " + e.message;
          console.warn("[KYC] PAN error:", e.message);
          console.warn("[KYC] PAN stack:", e.stack);
        }
      } else {
        panError = "No PAN document files returned by Sandbox";
        console.warn("[KYC]", panError);
      }
    } else {
      panError = panResult.error?.message || panResult.error || "PAN fetch failed";
      console.warn("[KYC] PAN not fetched. Status:", panResult.status, "Error:", JSON.stringify(panResult.error));
    }

    // ── Profile ──
    const profile = profileResult.success ? profileResult.data?.data : null;

    // ── Validate Aadhaar ──
    const validation = validateKycData(parsedAadhaar);

    // ── Cross-checks ──
    const normalize = (s) => s?.toLowerCase().replace(/\s+/g, " ").trim();

    const name_aadhaar_profile_match =
      profile?.name && parsedAadhaar?.identity?.name
        ? normalize(profile.name) === normalize(parsedAadhaar.identity.name)
        : null;

    const name_aadhaar_pan_match =
      parsedAadhaar?.identity?.name && parsedPan?.pan?.name
        ? normalize(parsedAadhaar.identity.name) === normalize(parsedPan.pan.name)
        : null;

    const dob_match =
      parsedAadhaar?.identity?.date_of_birth && parsedPan?.pan?.date_of_birth
        ? parsedAadhaar.identity.date_of_birth === parsedPan.pan.date_of_birth
        : null;

    const pan_verified = !!parsedPan?.pan?.pan_number;

    return res.json({
      kyc_status: validation.kyc_complete && pan_verified ? "verified" : validation.kyc_complete ? "aadhaar_only" : "incomplete",
      session_id,

      // ── Aadhaar data ──
      aadhaar: {
        identity:    parsedAadhaar.identity,
        address:     parsedAadhaar.address,
        photo_base64: parsedAadhaar.photo_base64,
      },

      // ── PAN data ──
      pan: parsedPan
        ? { ...parsedPan.pan, verified: true }
        : { verified: false, error: panError },

      // ── DigiLocker profile ──
      digilocker_profile: profile
        ? { name: profile.name, mobile: profile.mobile, email: profile.email, eaadhaar: profile.eaadhaar }
        : null,

      // ── Cross-checks (name + DOB match across documents) ──
      cross_checks: {
        name_aadhaar_profile_match,
        name_aadhaar_pan_match,
        dob_match,
        overall_match: name_aadhaar_profile_match !== false && name_aadhaar_pan_match !== false && dob_match !== false,
      },

      // ── Aadhaar validation breakdown ──
      validation,
    });
  } catch (err) {
    console.error("[KYC] Error:", err.message);
    return res.status(500).json({ error: "KYC verification failed", message: err.message });
  }
});


// ══════════════════════════════════════════════
// GET /digilocker/session/:session_id/pan/raw
// Debug endpoint — returns raw PAN response from
// Sandbox so you can see exact XML structure
// ══════════════════════════════════════════════
app.get("/digilocker/session/:session_id/pan/raw", async (req, res) => {
  const { session_id } = req.params;

  // Step 1: get file list from Sandbox
  const result = await callSandbox("GET", `/kyc/digilocker/sessions/${session_id}/documents/pan`);
  console.log("[PAN RAW] Sandbox response:", JSON.stringify(result, null, 2));

  if (!result.success) {
    return res.json({ error: "Sandbox returned error", details: result.error, status: result.status });
  }

  const files = result.data?.data?.files || [];
  if (files.length === 0) {
    return res.json({ error: "No PAN files returned", sandbox_response: result.data });
  }

  // Step 2: download actual XML/PDF content
  const results = [];
  for (const f of files) {
    try {
      const dl = await axios.get(f.url, { responseType: "text", timeout: 10000 });
      results.push({
        metadata: f.metadata,
        content_preview: dl.data?.substring(0, 1000), // first 1000 chars
        full_length: dl.data?.length,
      });
    } catch (e) {
      results.push({ metadata: f.metadata, download_error: e.message });
    }
  }

  return res.json({ files: result.data?.data?.files, downloaded: results });
});

// ══════════════════════════════════════════════
// GET /callback
// DigiLocker redirects here after user consent
// Redirects to frontend with session_id
// ══════════════════════════════════════════════
app.get("/callback", (req, res) => {
  console.log("✅ Callback hit. Full query:", req.query);

  // Sandbox can send session_id directly OR inside state param — handle both
  const session_id =
    req.query.session_id ||                   // direct param (most common)
    req.query.state?.split("|")[1] ||         // state pipe format
    null;

  console.log("✅ Resolved session_id:", session_id);

  // Redirect to kyc.html served by this same Express server
  res.redirect(`http://localhost:5500/kyc.html?session_id=${session_id}`);
});

// ─────────────────────────────────────────────
// 404 fallback
// ─────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ error: `Route ${req.method} ${req.path} not found.` });
});

// ─────────────────────────────────────────────
// START
// ─────────────────────────────────────────────
getAccessToken()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`\n🚀 Server running at http://localhost:${PORT}`);
      console.log("\n📋 Routes:");
      console.log("  GET  /health");
      console.log("  POST /digilocker/verify-user");
      console.log("  POST /digilocker/initiate");
      console.log("  GET  /digilocker/session/:id/status");
      console.log("  GET  /digilocker/session/:id/profile");
      console.log("  GET  /digilocker/session/:id/document/:doc_type");
      console.log("  POST /digilocker/session/:id/kyc/verify   ← parses XML + validates");
      console.log("  GET  /callback                             ← DigiLocker redirect");
    });
  })
  .catch((err) => {
    console.error("❌ Startup failed:", err.message);
    process.exit(1);
  });