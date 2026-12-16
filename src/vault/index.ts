import { arcLookup, heliumLookup, vivaldiLookup, type Cred } from "./chromium.ts";
import { CdpError } from "../cdp.ts";
import { keychainLookup } from "./keychain.ts";
import { bitwardenLookup } from "./bitwarden.ts";

export type BrowserStore = "helium" | "vivaldi" | "arc" | "bitwarden";
/**
 * Every store name `APINJ_BROWSER_STORES` accepts. Arc is opt-in only (being sunset).
 * `bitwarden` (issue #22) is opt-in only: read through `bw serve`, never in the default order.
 */
export const KNOWN_STORES: readonly BrowserStore[] = ["helium", "vivaldi", "arc", "bitwarden"];
/**
 * What is read when `APINJ_BROWSER_STORES` is unset and `CDP_BROWSER_APP` names no browser store: Helium, then
 * Vivaldi. Arc and Bitwarden are not read by default.
 */
export const DEFAULT_STORE_ORDER: readonly BrowserStore[] = ["helium", "vivaldi"];
/** The browser stores `CDP_BROWSER_APP` can name. Bitwarden is not a browser, so it never comes from there. */
const BROWSER_APP_STORES: readonly BrowserStore[] = ["helium", "vivaldi", "arc"];

/**
 * The store `CDP_BROWSER_APP` (the browser the agent drives, e.g. `Vivaldi`) names, or null (issue #25). Case,
 * surrounding spaces and a trailing `.app` are tolerated. Any other value (another browser, a path) is null, never an
 * error: the variable belongs to the machine, not to this tool.
 */
export function cdpBrowserStore(app: string | undefined): BrowserStore | null {
  const n = (app ?? "").trim().toLowerCase().replace(/\.app$/, "").trim();
  return BROWSER_APP_STORES.find((s) => s === n) ?? null;
}

/**
 * The order read when `APINJ_BROWSER_STORES` is unset (issue #25): the CDP browser's own store first, then the rest
 * of `DEFAULT_STORE_ORDER` (`Vivaldi` gives vivaldi, helium; `Arc` gives arc, helium, vivaldi, since naming Arc as
 * the browser opts it in). No recognised `CDP_BROWSER_APP` gives `DEFAULT_STORE_ORDER`.
 */
export function defaultStoreOrder(cdpBrowserApp?: string): BrowserStore[] {
  const first = cdpBrowserStore(cdpBrowserApp);
  return first ? [first, ...DEFAULT_STORE_ORDER.filter((s) => s !== first)] : [...DEFAULT_STORE_ORDER];
}

/**
 * Parse `APINJ_BROWSER_STORES` (a comma list from helium,vivaldi,arc,bitwarden). Unset or blank
 * means the default order (`defaultStoreOrder(cdpBrowserApp)`: the `CDP_BROWSER_APP` browser first, else helium,
 * vivaldi; arc only when listed or named). An unknown or duplicated name throws: a typo must not
 * silently drop the store the user meant to read first.
 */
export function parseStoreOrder(raw: string | undefined, cdpBrowserApp?: string): BrowserStore[] {
  if (raw === undefined || raw.trim() === "") return defaultStoreOrder(cdpBrowserApp);
  const out: BrowserStore[] = [];
  for (const part of raw.split(",")) {
    const n = part.trim().toLowerCase();
    if (!(KNOWN_STORES as readonly string[]).includes(n)) {
      throw new CdpError("invalid_config", `APINJ_BROWSER_STORES: unknown store "${part.trim()}" (allowed: ${KNOWN_STORES.join(", ")})`);
    }
    if (out.includes(n as BrowserStore)) throw new CdpError("invalid_config", `APINJ_BROWSER_STORES: duplicate store "${n}"`);
    out.push(n as BrowserStore);
  }
  return out;
}

type Backends = {
  /** Optional so a caller can chain a subset; production wires all four. */
  helium?: (d: string, opts: { name?: string }) => Promise<Cred | null>;
  vivaldi?: (d: string, opts: { name?: string }) => Promise<Cred | null>;
  arc?: (d: string, opts: { name?: string }) => Promise<Cred | null>;
  bitwarden?: (d: string, opts: { name?: string }) => Promise<Cred | null>;
  keychain: (n: string) => Promise<Cred | null>;
};
export type Resolved = { cred: Cred; backend: BrowserStore | "keychain" } | { found: false; tried: string[] };

/**
 * Resolution order is the `CDP_BROWSER_APP` browser's store first, else Helium, Vivaldi (overridable with `APINJ_BROWSER_STORES`, which can also add Arc), then Keychain, with two rules the caller depends on:
 *
 * 1. `name` SELECTS. When it is supplied the returned credential must be the one
 *    the name identifies: a browser row whose username is `name`, or the Keychain
 *    entry stored under `apinj:<name>`. Returning a domain-matched credential
 *    with a different identity is worse than returning nothing: the consent
 *    dialog then shows the wrong username and the wrong account is typed in.
 *    So a supplied `name` that matches nothing is a MISS, never a substitution.
 *    The `c.username !== name` re-check below is deliberate belt-and-braces: it
 *    holds even if a backend ignores the `name` it was handed.
 *
 * 2. A browser-store FAULT is not fatal to the chain (M5). A locked or unreadable
 *    store must not hide a credential in a later store. The first fault is
 *    remembered and re-thrown if every backend misses, so a locked vault never
 *    degrades into `not_found`, the fault-reads-as-miss shape invariant #3 forbids.
 *    A browser that is not installed is a MISS, not a fault.
 */
export async function resolveCredentialWith(b: Backends, domain: string, opts: { name?: string }, order: readonly BrowserStore[] = DEFAULT_STORE_ORDER): Promise<Resolved> {
  const name = opts.name;
  const tried: string[] = [];
  let fault: unknown = null;

  const stores = order.map((l) => [l, b[l]] as const);
  for (const [label, lookup] of stores) {
    if (!lookup) continue;
    tried.push(label);
    let c: Cred | null = null;
    try { c = await lookup(domain, { name }); }
    catch (e) { fault ??= e; }
    if (c && (!name || c.username === name)) return { cred: c, backend: label };
  }

  // The Keychain is keyed by ENTRY name, so `name` selects here by construction:
  // a hit under `apinj:<name>` IS the named credential, whatever its username.
  tried.push("keychain");
  const k = await b.keychain(name ?? domain);
  if (k) return { cred: k, backend: "keychain" };

  if (fault) throw fault;
  return { found: false, tried };
}

/**
 * Production wiring. The Bitwarden slot is filled ONLY when the order lists it, so
 * with the setting off there is no function to call at all, and `bw` is never
 * started (issue #22). `bitwarden` is injectable for tests.
 */
export function productionBackends(order: readonly BrowserStore[], bitwarden: NonNullable<Backends["bitwarden"]> = bitwardenLookup): Backends {
  return {
    helium: (d, o) => heliumLookup(d, {}, o),
    vivaldi: (d, o) => vivaldiLookup(d, {}, o),
    arc: (d, o) => arcLookup(d, {}, o),
    ...(order.includes("bitwarden") ? { bitwarden } : {}),
    keychain: keychainLookup,
  };
}

export async function resolveCredential(domain: string, opts: { name?: string } = {}): Promise<Resolved> {
  const order = parseStoreOrder(process.env.APINJ_BROWSER_STORES, process.env.CDP_BROWSER_APP);
  return resolveCredentialWith(productionBackends(order), domain, opts, order);
}
