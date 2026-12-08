// ── data/page-scam-reasons.js ─────────────────────────────────────────────────
// 4.7.0 — the ONE table of warning-page reasons that are not an exfiltration channel: what a page tried to make
// the user do, how the warning looks, and what its buttons do. Read by the service worker (which reasons exist,
// how "Go back" behaves — core/page-scam-guard.js, background.js) and by ui/warning.js (text and look).
//
//   clickFix    — blockClickFix: the page put a command on the clipboard for the user to run (ClickFix, FileFix, the
//                 macOS Script Editor link). Red. The command was not copied.
//   consentFix  — blockConsentFix: the user pasted a sign-in address (http://localhost/?code=… or a Microsoft
//                 sign-in return address) into a website — that address is a key to the account. Red. Not pasted.
//   deviceCode  — warnDeviceCodePages: another website sent the user to a device sign-in page (microsoft.com/devicelogin
//                 …), where a code the attacker gives signs the ATTACKER's device into the user's account. Amber:
//                 the page itself is real; only the user knows whether they started the sign-in.
//   paymentSkimmer — warnPaymentSkimmer (5.0.2): the page loaded a fake tracking-pixel script (claims to be Facebook's
//                 loader but is served from the wrong domain) or drew a payment-field overlay that is not
//                 same-origin with the page — the two "SuperPixel"/Magecart card-skimmer signals. Red: the page
//                 is actively trying to steal card data, not merely suspicious.
//   xssLink     — warnXssLinks (5.1.2): another website sent the user to a page whose address carries script code
//                 (reflected XSS). Amber, like deviceCode: the page itself is real — the danger is what the link adds.
//   fakeSignInWindow — blockFakeSignInWindow (5.0.6; was an in-page dialog since 4.7.0): a box around a password field draws
//                 its own title bar and address of ANOTHER site's sign-in (Browser-in-the-Browser). Red. Moved to
//                 this warning page because the page itself could remove an in-page dialog (C47) — and a phishing
//                 page is exactly the page that wants to.
//   clickFixLure — blockClickFix (extended, 6.1.1): the page SHOWS ClickFix steps (open Run or a terminal, paste, a
//                 fake "verify you are human") — also when the command itself never reached 3P Matrix. Red.
//   walletSwap  — blockClickFix (extended, 5.2.0, S3): the user's own copied wallet address was replaced by a
//                 different address of the same format before it reached the clipboard. Red. The swap was blocked —
//                 the user's own copy stands.
//   recoveryPhrase — blockSharedCodes (extended, next version): the user pasted or typed a wallet recovery phrase
//                 (12–24 BIP-39 words) on a website — core/recovery-phrase.js. Red: real wallets never ask for it there.
//   pasteCard / pasteSecret / pasteId — warnSensitivePaste (next version, 3P Matrix only): a card number, a private key
//                 or token, or the user's national ID number pasted into a message box (AI chats, mail, chat) —
//                 core/sensitive-paste.js. Amber: the user's own choice, not an attack. {what} (pasteId) = the number's
//                 local name, from the warning URL (WARNING_NAME_PARAM).
//
// Fields
//   id          warning-page parameter value (WARNING_REASON_PARAM); never equal to an exfiltration channel id
//   look        LOOK.PHISHING (red) | LOOK.ATTENTION (amber, the "suspicious" look)
//   leave       LEAVE.SITE (walk back until another website — core/leave-site.js) | LEAVE.NEW_TAB (straight to a
//               new-tab page: going back would land on the site that sent the user)
//   scoreSite   true = the warning also shows the site's own risk score (stage 1 + 2), as other warnings do
//   canTrust    false = no "Always …" button
//   allow       5.1.3 — the button's allow-list line: { category (data/allow-categories.js), from: ALLOW_FROM.PAGE (the
//               page's site) or ALLOW_FROM.SENDER (the site that sent the user — deviceCode, xssLink: allowing
//               microsoft.com or the attacked site would be meaningless), label: "Always allow" (a block) or
//               "Always ignore" (a warning) }
//   title/intro/signal  the text; {place} (clickFix) = where the OS runs a pasted command (RUN_PLACE_BY_OS),
//               {referrer} (deviceCode) = the site that sent the user
//   back/cont   button labels (null = the warning page's own default label)
//   note        replaces the warning page's small print (null = keep it)
// ─────────────────────────────────────────────────────────────────────────────

import { ALLOW_CATEGORY } from "./allow-categories.js";
export const LOOK  = Object.freeze({ PHISHING: "phishing", ATTENTION: "attention" });
export const LEAVE = Object.freeze({ SITE: "site", NEW_TAB: "newTab" });
export const ALLOW_FROM = Object.freeze({ PAGE: "page", SENDER: "sender" });   // 5.1.3
export const ALWAYS_LABEL = Object.freeze({ ALLOW: "Always allow", IGNORE: "Always ignore" });   // block / warning

export const PAGE_SCAM_KIND = Object.freeze({
  CLICK_FIX:       "clickFix",
  CONSENT_FIX:     "consentFix",
  DEVICE_CODE:     "deviceCode",
  PAYMENT_SKIMMER: "paymentSkimmer",   // 5.0.2
  FAKE_SIGN_IN_WINDOW: "fakeSignInWindow",  // 5.0.6
  XSS_LINK:        "xssLink",           // 5.1.2
  SHARED_CODE:     "sharedCode",        // 5.1.3 — blockSharedCodes (never-share codes)
  BROWSER_LOCKER:  "browserLocker",     // 5.1.5 — blockDialogSpam: a support-scam sign (dialog loop, keyboard lock, fullscreen)
  WALLET_SWAP:     "walletSwap",        // 5.2.0 (S3) — blockClickFix (extended): a copied wallet address was swapped
  RECOVERY_PHRASE: "recoveryPhrase",    // next version — blockSharedCodes (extended): a wallet recovery phrase entered
  PASTE_CARD:      "pasteCard",         // next version — warnSensitivePaste: a card number pasted into a message box
  PASTE_SECRET:    "pasteSecret",       // …a private key or access token
  PASTE_ID:        "pasteId",            // …the user's national ID number ({what} = its local name)
  CLICK_FIX_LURE:  "clickFixLure"       // 6.1.1 — blockClickFix (extended): the page shows ClickFix steps
});

// Where a pasted command would run, per chrome.runtime.getPlatformInfo().os (user decision 2026-11-06: Linux
// names Ctrl+Alt+T). Unknown os → DEFAULT.
export const RUN_PLACE_BY_OS = Object.freeze({
  win:     "the Run window (Win+R), PowerShell or the File Explorer address bar",
  mac:     "Terminal, Spotlight or Script Editor",
  linux:   "a terminal (Ctrl+Alt+T) or the Alt+F2 run window",
  cros:    "a terminal",
  default: "a terminal or a run window"
});

export const PAGE_SCAM_REASONS = Object.freeze([
  // 5.1.5 (owner, 2026-11-24): a fake "your computer is infected" page showed a lock-up trick. Red.
  // Next version (owner 2026-12-07): "Go back" walks back until another website (LEAVE.SITE) instead of opening a
  // new tab. The scam page's history is often filled with itself, but Chrome's history-manipulation intervention
  // makes chrome.tabs.goBack skip entries a page added without a click (tested Chrome 158: trap page with 5 entries,
  // previous site reached in 2 steps; 6 when the user had clicked on the page). No earlier website → new tab.
  { id: PAGE_SCAM_KIND.BROWSER_LOCKER, look: LOOK.PHISHING, leave: LEAVE.SITE, scoreSite: true, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.ALLOW },
    title: "This page tried to lock your browser",
    intro: "Fake \u201cyour computer is infected\u201d pages trap you with endless pop-ups, full screen or a locked keyboard, then ask you to call a number or install something. Your computer is fine. Do not call, do not install anything — close this page.",
    signal: "This page tried to trap the browser — typical of a tech-support scam",
    back: null, cont: null, note: null },
  { id: PAGE_SCAM_KIND.CLICK_FIX, look: LOOK.PHISHING, leave: LEAVE.SITE, scoreSite: true, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.ALLOW },
    title: "This page tried to make you run a command on your computer",
    intro: "No real CAPTCHA, update or error message ever asks you to paste something into {place}. The command was not copied. Close this page.",
    signal: "This page put a hidden command on the clipboard — typical of a ClickFix scam",
    back: null, cont: null, note: null },
  // 6.1.1 (owner 2026-12-08): the lure itself — nothing may have been blocked, so the text does not say it was.
  { id: PAGE_SCAM_KIND.CLICK_FIX_LURE, look: LOOK.PHISHING, leave: LEAVE.SITE, scoreSite: true, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.ALLOW },
    title: "This page wants you to run a command on your computer",
    intro: "No real CAPTCHA, update or error message ever asks you to paste something into {place}. Do not paste anything this page asked you to paste. Close this page.",
    signal: "This page shows fake \u201cverify you are human\u201d steps that end in pasting into Run or a terminal — typical of a ClickFix scam",
    back: null, cont: null, note: null },
  { id: PAGE_SCAM_KIND.CONSENT_FIX, look: LOOK.PHISHING, leave: LEAVE.SITE, scoreSite: true, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.ALLOW },
    title: "This page asked you to paste a sign-in address",
    intro: "Never copy an address that starts with http://localhost — or any sign-in return address — into a website. It gives that site access to your account. 3P Matrix did not paste it.",
    signal: "This page asked for a sign-in return address — typical of a ConsentFix account takeover",
    back: null, cont: null, note: null },
  { id: PAGE_SCAM_KIND.DEVICE_CODE, look: LOOK.ATTENTION, leave: LEAVE.NEW_TAB, scoreSite: false, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.SENDER, label: ALWAYS_LABEL.IGNORE },
    title: "Did you start this sign-in yourself?",
    intro: "{referrer} sent you here to enter a code. Scammers use this page to take over accounts: the code signs THEIR device into YOUR account. Only continue if you started the sign-in yourself, on your own TV, app or computer.",
    signal: "Opened from another website, not typed or from a bookmark",
    back: "No, leave", cont: "Yes, I started it",
    note: "“Yes, I started it” opens the page for this tab only. Typing the address yourself never shows this question." },
  { id: PAGE_SCAM_KIND.PAYMENT_SKIMMER, look: LOOK.PHISHING, leave: LEAVE.SITE, scoreSite: true, canTrust: true, allow: { category: ALLOW_CATEGORY.TAMPER, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.IGNORE },
    title: "This page shows signs of a payment-skimming scam",
    intro: "A script on this page pretended to be a well-known tracking pixel, or a payment box was drawn that does not actually belong to this site — both are used to quietly copy card details as you type them. Close this page rather than enter any payment information here.",
    signal: "A fake tracking-pixel loader or an unrelated payment overlay was found on this page — typical of a Magecart card-skimming scam",
    back: null, cont: null, note: null },
  { id: PAGE_SCAM_KIND.FAKE_SIGN_IN_WINDOW, look: LOOK.PHISHING, leave: LEAVE.SITE, scoreSite: true, canTrust: true, allow: { category: ALLOW_CATEGORY.TAMPER, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.IGNORE },
    title: "This page drew a fake sign-in window",
    intro: "A box on this page draws its own title bar and address bar around a password field, pretending to be the sign-in window of another site such as Google or Microsoft. A real sign-in window is a separate browser window with the browser's own address bar. Do not enter your password here.",
    signal: "A drawn \u201cwindow\u201d around a password field shows the address of a sign-in provider that is not this site — typical of a Browser-in-the-Browser phishing page",
    back: null, cont: null, note: null },
  { id: PAGE_SCAM_KIND.XSS_LINK, look: LOOK.ATTENTION, leave: LEAVE.NEW_TAB, scoreSite: false, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.SENDER, label: ALWAYS_LABEL.IGNORE },
    title: "This link carries script code",
    intro: "{referrer} sent you to this page with code hidden in the link. This is called cross-site scripting (XSS): if this site runs that code, it acts as you — with your sign-in. Only continue if you trust where the link came from.",
    signal: "Hidden code in a link from another website",
    back: "Leave", cont: "Continue anyway",
    note: "“Continue anyway” opens the page for this tab only. Links within the same site never show this warning." },
  { id: PAGE_SCAM_KIND.SHARED_CODE, look: LOOK.ATTENTION, leave: LEAVE.NEW_TAB, scoreSite: false, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.ALLOW },
    title: "Never share this code",
    intro: "You tried to paste a one-time, sign-in or recovery code into a message box. A real company never asks you to send such a code — anyone who has it can sign in as you. If someone on the phone or in a chat asked for it, it is a scam.",
    signal: "A one-time or recovery code pasted into a chat, mail or other message box",
    back: "Leave", cont: "Continue anyway",
    note: "The paste was stopped. “Continue anyway” returns to the page for this tab only; type the text yourself if it really is not a code." },
  { id: PAGE_SCAM_KIND.WALLET_SWAP, look: LOOK.PHISHING, leave: LEAVE.SITE, scoreSite: true, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.ALLOW },
    title: "This page swapped a wallet address you copied",
    intro: "A crypto wallet address you copied was quietly replaced by a different address of the same kind before it reached the clipboard — a common way to redirect a payment to the attacker. Your own copy was kept. Check the address again before you paste it anywhere.",
    signal: "A copied wallet address was replaced by a different one on this page — typical of a clipboard-hijacking scam",
    back: null, cont: null, note: null },
  { id: PAGE_SCAM_KIND.RECOVERY_PHRASE, look: LOOK.PHISHING, leave: LEAVE.SITE, scoreSite: true, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.ALLOW },
    title: "This website asks for your wallet recovery phrase",
    intro: "You entered the words of a wallet recovery phrase on this website. Real wallets never ask for it on a website: anyone who has these words can empty your wallet. Do not send it.",
    signal: "A wallet recovery phrase entered on a website — typical of a wallet-draining scam",
    back: null, cont: null, note: null },
  { id: PAGE_SCAM_KIND.PASTE_CARD, look: LOOK.ATTENTION, leave: LEAVE.NEW_TAB, scoreSite: false, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.ALLOW },
    title: "This looks like a card number",
    intro: "Be careful where you paste it: AI chats and other message boxes can keep and reuse what you paste.",
    signal: "A card number pasted into a message box",
    back: "Leave", cont: "Continue anyway",
    note: "The page was closed before anything was sent. “Continue anyway” returns to it for this tab only." },
  { id: PAGE_SCAM_KIND.PASTE_SECRET, look: LOOK.ATTENTION, leave: LEAVE.NEW_TAB, scoreSite: false, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.ALLOW },
    title: "This looks like a secret key or access token",
    intro: "Be careful where you paste it: AI chats and other message boxes can keep and reuse what you paste. Anyone who has it can use your account or service.",
    signal: "A private key or access token pasted into a message box",
    back: "Leave", cont: "Continue anyway",
    note: "The page was closed before anything was sent. “Continue anyway” returns to it for this tab only." },
  { id: PAGE_SCAM_KIND.PASTE_ID, look: LOOK.ATTENTION, leave: LEAVE.NEW_TAB, scoreSite: false, canTrust: true, allow: { category: ALLOW_CATEGORY.SCAM, from: ALLOW_FROM.PAGE, label: ALWAYS_LABEL.ALLOW },
    title: "This looks like your {what}",
    intro: "Be careful where you paste it: AI chats and other message boxes can keep and reuse what you paste. Together with a copy of your ID it is enough for identity fraud.",
    signal: "Your {what} pasted into a message box",
    back: "Leave", cont: "Continue anyway",
    note: "The page was closed before anything was sent. “Continue anyway” returns to it for this tab only." }
].map((r) => Object.freeze(r)));

export const PAGE_SCAM_REASON_BY_ID = Object.freeze(Object.fromEntries(PAGE_SCAM_REASONS.map((r) => [r.id, r])));
export const UNKNOWN_REFERRER_TEXT = "Another website";
export const UNKNOWN_NAME_TEXT = "national ID number";   // next version: pasteId {what} when the URL carries none   // deviceCode {referrer} when the sending site is not known
