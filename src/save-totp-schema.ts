// src/save-totp-schema.ts
// The save_totp tool's name, description and input schema, with no imports, so
// tools.ts can register it without importing totp-enrol.ts (which imports
// tools.ts: a static import both ways is an init-order cycle).
export const SAVE_TOTP_META = {
  name: "save_totp",
  description:
    "Store an authenticator (TOTP) seed while enrolling, as apinj-totp:<name>, WITHOUT the seed passing through " +
    "the model. The seed is read from the page inside the server: the element at <selector> (an otpauth:// link, " +
    "an element or input holding only the key, or a QR image via the browser's BarcodeDetector), or the page's one " +
    "otpauth:// link when no selector is given. The tab must be on <origin>. Refuses an existing seed (exists). " +
    "Written over stdin, read back and used once to prove it works; with confirm:true the first code is typed into " +
    "the one-time-code field on this tab. fill_totp may later type codes into <origin> as a logged, mapped origin. " +
    "Returns only {saved, name, origin, account, verified, confirmTyped?, confirmReason?} or {saved:false, reason}; " +
    "never the seed, a mask of it, or a code.",
  inputSchema: {
    type: "object",
    properties: {
      tabId: { type: "string", description: "CDP target id of the enrolment tab" },
      name: { type: "string", description: "Entry name ([a-z0-9][a-z0-9._-], max 64); stored as apinj-totp:<name>. Use the credential's name (or <site>-<username>, e.g. github-alice) so fill_totp finds it" },
      origin: { type: "string", description: "The enrolment page's origin, e.g. https://account.example.com; must match the tab" },
      account: { type: "string", description: "Account label stored with the seed (default: name)" },
      selector: { type: "string", description: "CSS selector of the element holding the key, the otpauth:// link, or the QR image" },
      confirm: { type: "boolean", description: "Type the first code into this tab's one-time-code field" },
    },
    required: ["tabId", "name", "origin"],
    additionalProperties: false,
  },
} as const;
