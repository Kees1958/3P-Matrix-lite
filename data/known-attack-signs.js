// ── data/known-attack-signs.js ────────────────────────────────────────────────
// Signs of KNOWN web attacks (skimmers, injected loaders, hijacked script CDNs), each taken from a public incident
// report (`sources`). Hand-maintained in Shared_Extension_Utilities; reviewed at every major release of an extension
// that copies it (reviewOn "major").
//
// Used by the "deep check on suspicion" (3P Matrix / Safe Surfing Sentinel): ONLY on a page that is already rated
// Suspicious (site check) or has a Suspicious tamper rating, the page is searched once for these signs. Nothing here
// blocks anything; a match is one more tamper finding ("Known attack sign").
//
// Format — one entry per attack:
//   id        stable key (lower case, a-z 0-9 -)
//   name      shown to the user
//   reported  date of the first public report (YYYY-MM-DD, or YYYY-MM when the report gives only the month)
//   sources   public reports the signs were taken from
//   signs     [kind, value] or [kind, value, weight] — kinds and default weights below
//
// Kinds (what the page is searched for — compared in lower case, except `global`, `storage` and `cookie` names):
//   host      a script, frame or request host: the host itself or any of its subdomains. Its base64 forms
//             (a URL hidden with atob()) are searched in inline scripts too.
//   path      host + path prefix of a script, frame or request address ("firestore.googleapis.com/v1/projects/x/")
//   endpoint  the END of a request path on any host ("/fb_metrics.php") — weaker: such names can be reused
//   marker    a text in an inline script, a data: script, or a script/frame address
//   global    an own property of the page's window (name only, never read)
//   storage   a localStorage / sessionStorage key: "local:<prefix>", "session:<prefix>" or "any:<prefix>"
//   cookie    a cookie name the page's scripts can see
// An attack matches when the weights of its DIFFERENT signs found add up to KNOWN_ATTACK_MATCH_MIN: one host, path
// or marker is enough; globals, storage keys, cookies and endpoints count only together (short names collide).
// ─────────────────────────────────────────────────────────────────────────────

export const KNOWN_ATTACK_SIGN_KIND = Object.freeze({
  HOST: "host", PATH: "path", ENDPOINT: "endpoint", MARKER: "marker", GLOBAL: "global", STORAGE: "storage", COOKIE: "cookie"
});
export const KNOWN_ATTACK_WEIGHT = Object.freeze({
  host: 2, path: 2, marker: 2,                 // one is enough
  endpoint: 1, global: 1, storage: 1, cookie: 1  // need a second sign
});
export const KNOWN_ATTACK_MATCH_MIN = 2;
export const KNOWN_ATTACK_STORAGE_AREA = Object.freeze({ LOCAL: "local", SESSION: "session", ANY: "any" });

export const KNOWN_ATTACKS = Object.freeze([
  {
    id: "optimjack",
    name: "OPTIMJACK (hijacked Optimizely snippets: card skimmer and wallet swapper)",
    reported: "2026-11-16",
    sources: [
      "https://www.stepsecurity.io/blog/optimjack-optimizely-hosted-scripts-crypto-clipper-card-skimmer",
      "https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/11/CSA_research_note_optimjack_optimizely_script_supply_chain_20261118-csa-styled.pdf"
    ],
    signs: [
      ["host", "1688360.cc"], ["host", "webshell.lol"],
      ["host", "eil786npto9u5bq.icu"], ["host", "1y69gy2mdzaltz1.icu"], ["host", "gm38duxoihbmy5o.icu"],
      ["host", "5vobauua3ojpklx.icu"], ["host", "p55abnw2pnsz0bo.icu"], ["host", "je4ft3gn8vxudum.icu"],
      ["host", "l7bcsnwc7nzr3uo.icu"], ["host", "q1ls1ho9x7wsxlu.icu"], ["host", "ios-hack.icu"],
      ["marker", "1688360"],
      ["endpoint", "/hit.php"], ["endpoint", "/card.php"], ["endpoint", "/jiujiu888/index.js"],
      ["global", "_k7"], ["global", "_qxc"], ["global", "_shot"]
    ]
  },
  {
    id: "polyfill-funnull",
    name: "Polyfill.io / BootCDN / Staticfile script CDNs (redirects to scam sites)",
    reported: "2024-06-25",
    sources: [
      "https://sansec.io/research/polyfill-supply-chain-attack",
      "https://www.bleepingcomputer.com/news/security/polyfillio-bootcdn-bootcss-staticfile-attack-traced-to-1-operator",
      "https://censys.com/?p=1456"
    ],
    signs: [
      ["host", "polyfill.io"], ["host", "polyfill.com"], ["host", "polyfill.site"], ["host", "bootcss.com"],
      ["host", "bootcdn.net"], ["host", "staticfile.org"], ["host", "staticfile.net"], ["host", "unionadjs.com"],
      ["host", "xhsbpza.com"], ["host", "union.macoms.la"], ["host", "newcrbpc.com"]
    ]
  },
  {
    id: "svg-onload-skimmer",
    name: "SVG-onload card skimmer (fake checkout on Magento stores)",
    reported: "2026-04-07",
    sources: ["https://sansec.io/research/svg-onload-magecart-skimmer"],
    signs: [
      ["host", "statistics-for-you.com"], ["host", "statistics-renew.com"], ["host", "morningflexpleasure.com"],
      ["host", "reusable-flex.com"], ["host", "goingfatter.com"], ["host", "wellfacing.com"],
      ["marker", "site:'rand0m'"],
      ["endpoint", "/fb_metrics.php"],
      ["storage", "local:_mgx_cv"]
    ]
  },
  {
    id: "stripe-gtm-skimmer",
    name: "Card skimmer run through Google Tag Manager and Stripe",
    reported: "2026-06-04",
    sources: ["https://sansec.io/research/stripe-api-skimmer-infrastructure"],
    signs: [
      ["marker", "gtm-p6kzmf63"], ["marker", "gtm-55976flp"], ["marker", "gtm-msdhv3hg"], ["marker", "gtm-tv4cshvn"],
      ["marker", "braintree-payment-app"], ["marker", "egau3x9pamj8ryrnjspv"], ["marker", "cus_tffjaazqnoyenr"],
      ["path", "firestore.googleapis.com/v1/projects/braintree-payment-app/"],
      ["storage", "local:cus_customer_id"], ["storage", "local:_d_data_customer_"]
    ]
  },
  {
    id: "deepvein-loader",
    name: "Magento database loader and traffic router (953 stores)",
    reported: "2026-10-24",
    sources: ["https://cybersecuritynews.com/hackers-infect-953-online-stores/"],
    signs: [
      ["host", "deepveindrilling.com"], ["host", "additionalver.com"], ["host", "lanhd6549tdhse.top"],
      ["host", "neswnsssn.click"], ["host", "manulfie.click"], ["host", "hdfdsi84j3h.top"], ["host", "c85grt98sd.com"],
      ["host", "leqdger.click"], ["host", "crypto-insider.top"],
      ["storage", "local:fpCode"], ["storage", "local:136c1e07507f4a97"], ["storage", "local:136c1e07507f4a98"]
    ]
  },
  {
    id: "clearfake-bsc-testnet",
    name: "ClearFake fake-CAPTCHA loader (code kept in BNB testnet contracts)",
    reported: "2026-05",
    sources: ["https://www.trendmicro.com/en_us/research/26/e/smart-contracts-for-command-and-control.html"],
    signs: [
      ["marker", "0xa1decfb75c8c0ca28c10517ce56b710baf727d2e"], ["marker", "0x46790e2ac7f3ca5a7d1bfce312d11e91d23383ff"],
      ["marker", "0x68dce15c1002a2689e19d33a3ae509dd1feb11a5"], ["marker", "0xf4a32588b50a59a82fba148d436081a48d80832a"],
      ["marker", "stop watching us :)"],
      ["host", "bsc-testnet-rpc.publicnode.com", 1],   // a public RPC service: alone it is not enough
      ["cookie", "cjs_id"]
    ]
  }
].map((a) => Object.freeze({ ...a, sources: Object.freeze(a.sources), signs: Object.freeze(a.signs.map((s) => Object.freeze(s))) })));
