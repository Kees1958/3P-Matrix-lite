Privacy Policy for 3P Matrix — content firewall

Last Updated: December 2026 (version 6.0.0)

Introduction

3P Matrix — content firewall is a Chrome extension that controls third-party content, adds security protections and warns about suspicious sites, risky downloads and pages that are being tampered with. This policy explains what the extension processes, where, and what — if anything — leaves your device.

In short

3P Matrix does not collect, sell or share personal information. It has no account, no analytics and no server of its own. It keeps no browsing history. Everything below happens inside your browser, except the few online checks listed under "What leaves your device", which only send a site or download address, never anything about you.

What 3P Matrix does not do

Collect personally identifiable information
Track your activity or build a profile of you
Store or send your browsing history
Store or send anything you type into a page (passwords, card numbers, form text or any other input)
Load or run code from the internet
Use analytics or advertising services

How the protections work (all on your device)

Blocking: third-party scripts, frames and requests are blocked or allowed by Chrome's built-in Declarative Net Request engine, according to the level you chose. The extension does not read the content of any request.

Blocked-request count: the extension does not count blocked requests in the background. Chrome itself counts the requests the extension's rules blocked on a page and shows that number on the toolbar icon; the extension does not see it. (Since 6.0.0 the popup no longer asks Chrome for this count.) The background only notices a blocked request to the known data-theft channels (messaging bots and similar), to open that warning.

Page protections: small scripts bundled with the extension run inside web pages to stop known scams (fake payment and protocol handlers, browser-locker tricks, ClickFix and ConsentFix clipboard scams, fake sign-in windows, payment-skimmer overlays, obfuscated code) and to warn when a password form sends to another site. They look at what the page does — for example the address a form sends to, or the text a page tries to put on your clipboard — and decide on the spot. They do not read or send the values you type.

Never-share codes (since 5.1.3, Scam protection): when you paste text into a message box (a chat or mail field), the pasted text is checked on the spot, inside the page, for the shape of a one-time or recovery code. If it has that shape, the paste is stopped and a warning opens; the text itself is never stored or sent anywhere — only the fact that a code was stopped reaches the extension's background.

Tamper Protection (since 5.1.0): bundled page scripts check whether a page's built-in functions were replaced and, on banking, payment and checkout pages (or on every page at protection levels 4–5), watch what the page does with your data. To notice a password, card number, IBAN (bank-account number) or (since 5.1.4) a crypto wallet's recovery phrase being sent to another site, the value in a password, card or IBAN field (or in any text field whose value is a card number, an IBAN or a recovery phrase) is compared with the outgoing request or address INSIDE the page, at that moment. The value is never stored, never sent to the extension's background and never sent anywhere; only the name of the destination site is passed on, to decide whether to warn. On pages it watches closely, the names of the sites the page's scripts come from are also passed to the extension's background and checked there against the extension's built-in lists, on your device; only a suspicious one is looked up online (see "Tamper protection check" below). When a page's own address contains script code, the page script also watches where the page puts HTML; only the name of that place (such as "innerHTML") is passed on, never the address or the page content. Since 5.1.3 the page script also says whether the page holds a password or card field hidden as a trick (yes or no — never the field or its value) and when disguised code was stopped (only the name of the function, such as "eval"). The check of outgoing data only starts once you typed (or your browser filled in) a password, card number or IBAN on a watched page; it then also compares the addresses the page loads (images, style sheets, scripts) with what you typed, inside the page. The password-form, skimmer and fake sign-in warnings are also recorded as findings (only the destination or imitated site's name). Each page gets a risk rating from what was found; the rating and the findings are kept in memory for open tabs only. Since 5.1.3 only pages chosen by the four ticks under "Enable tamper detection" are watched closely; other pages send nothing to the extension's background.

XSS link warning (since 5.1.2): when another website opens a page whose address contains script code, the extension compares the address with a few fixed patterns in its background, on your device, and may show a warning. The address is not stored or sent anywhere. When data a site receives is changed by another script, only the names of the changed fields are shown — never their values. What tamper protection finds is kept in memory for open tabs only and cleared when the tab closes.

The matrix in the popup (since 6.0.0, replaces Show Matrix): when you open the popup on a tab, the extension starts listing the sites that tab connects to (host names, how many requests of each type, and per host and type the first address seen and the first one that was blocked, with the page that asked for it — kept only to check them against your rules; no content is read). The list is kept in memory only, for that tab, and stops 10 minutes after you last opened the popup on it, or when you close the tab. Nothing is recorded for tabs you never opened the popup on.

What leaves your device (only these, only for the purpose stated)

Tamper protection check: the warning about a suspicious site makes no online check. Only when tamper protection finds that a page sends something you typed (a password, card number, IBAN or recovery phrase) to another site, changes where a form sends to, or loads a suspicious script from another site, that other site's domain name (for example example.com — never the full address, the page or what you typed) is looked up at rdap.org (domain age). When something you typed was sent there, the name is also looked up at the two DNS threat-intelligence services you selected (Quad9, Cloudflare Security, Control D, DNS4EU Protective or CleanBrowsing Security). You can set both DNS services to None.

Download check: when you download a program, script or archive, its download address may be checked the same way (domain age and DNS checks). Since 5.1.3 the extension also asks the tab that started a download (any download the download protection applies to), once, as the download starts and on your device, whether you clicked or pressed a key there in the last few seconds (yes or no — nothing about what you clicked); the answer is kept in memory only until that download's check is done, and nothing leaves your device. If you entered your own VirusTotal API key, the download's address is also checked at VirusTotal under your key. Without a key nothing is sent to VirusTotal. The file itself is never uploaded.

Browser update check: once a day the extension asks Google's public Chrome version service which version is current for your operating system, to tell you when a security update is waiting. Only the platform name is sent.

What is stored on your device (chrome.storage)

Your protection level and startup level
Protections you switched off
Sites you locked to a level, and your allow list (since 5.1.3 one list with a category per line: All, Download, Firewall, Scam or Tamper)
Your safer-regions (top-level domain) choices
Your matrix rules ("My rules"), and the CODE | ALL choice per level
Your light / dark theme choice
Your DNS check choices
Your download-protection settings, including your VirusTotal API key if you entered one
The result of the last browser update check

For the current browser session only (cleared when the browser closes): the site shown in each open tab with its risk symbol and tamper rating, the sites you chose "Continue once" for in a tab, downloads that are waiting for your decision, and matrix rules you have not saved yet (temporary rules).

None of this is sent anywhere. "Save settings" writes it to a file only when you ask; that file contains your VirusTotal API key, so keep it private.

Permissions

declarativeNetRequest: blocking and allowing requests inside the browser.
storage: your settings, as listed above.
webNavigation, tabs: knowing which site a tab shows, to apply your level and show warnings.
webRequest: noticing the start of a new page in a tab (its address, for the site check and the warnings), a blocked request to a known data-theft channel, and (since 6.0.0) the host names a tab connects to while its popup matrix is recording (no content is read).
publicSuffix (since 6.0.0): Chrome's own list of domain endings (such as .co.uk or github.io), to tell which site a host name belongs to. It is a lookup inside the browser; nothing is sent. (The activeTab permission is no longer used since 6.0.0.)
scripting: registering the bundled page scripts described above, and (since 5.1.3) the one-time "was there a click?" question to the tab that started a download; no remote code.
downloads: checking downloads and holding risky ones until you decide.
alarms: the daily browser update check and cleaning up finished download checks.
Access to all sites: needed to apply the protections on every site you visit.

Children's privacy

3P Matrix collects no personal information from anyone, including children.

Changes to this policy

When a version changes what the extension processes, this policy is updated with it and the date above changes.

Contact

Questions about this policy: open an issue at https://github.com/Kees1958/3P-Matrix-lite
