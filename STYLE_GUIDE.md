# Style Guide — 3P Matrix light and dark theme (6.0.0)

Owner 2026-12-04: every extension has a light and a dark theme, on every page (popup, Protections panel with My
rules, warning windows). Mechanism taken over from 3D Matrix Evolution: every colour is ONE token in `ui/theme.css`,
declared once with its light and dark value side by side (`light-dark()`). `color-scheme: light dark` on `:root`
follows the browser/OS (Auto); `ui/theme.js` puts `.light` or `.dark` on `<html>` to force one (the popup's sun ·
moon switch; a `localStorage` mirror lets every page paint in the right theme at once). No colour is typed in any
other stylesheet — the only exception is the download warning's page colour, which the user picks.
Level colours: `--level-N` (fill), `--level-N-text` (as text), `--on-level-N` (text on the fill); a page selects them
with `data-level` on `<html>` (`--accent`, `--accent-text`, `--on-accent`).

Every ratio below is **computed** by `tools/check-contrast.mjs` (complete-check step `contrast`) from the real tokens
in both themes — WCAG relative luminance, `light-dark()`, `var()` and `color-mix(in srgb …)` resolved — not eyeballed.
Bars: **4.5:1** normal text, **3:1** large/bold text and meaningful non-text UI; a pass by less than 0.3 counts as a
defect ("a bare pass is a defect"). Regenerate this table with `node tools/check-contrast.mjs --markdown`.

## Every pair, both themes (computed)

| Pair | Tokens | Bar | Light | Dark |
|---|---|---|---|---|
| body text | `--muted` on `--bg` | 4.5:1 | 7.56:1 ✅ | 11.11:1 ✅ |
| body text on panels | `--muted` on `--surface` | 4.5:1 | 6.87:1 ✅ | 10.03:1 ✅ |
| strong text / host names | `--bright` on `--bg` | 4.5:1 | 18.87:1 ✅ | 18.87:1 ✅ |
| strong text on panels | `--bright` on `--surface` | 4.5:1 | 17.15:1 ✅ | 17.03:1 ✅ |
| de-emphasised text (notes) | `--dim` on `--bg` | 4.5:1 | 6.08:1 ✅ | 7.63:1 ✅ |
| de-emphasised text on panels | `--dim` on `--surface` | 4.5:1 | 5.52:1 ✅ | 6.89:1 ✅ |
| control outlines (inputs, tick dots) | `--dim` on `--bg` | 3:1 | 6.08:1 ✅ | 7.63:1 ✅ |
| control outlines on panels | `--dim` on `--surface` | 3:1 | 5.52:1 ✅ | 6.89:1 ✅ |
| section titles | `--title` on `--bg` | 4.5:1 | 18.87:1 ✅ | 13.64:1 ✅ |
| grid header title | `--title` on `--surface` | 4.5:1 | 17.15:1 ✅ | 12.31:1 ✅ |
| status line | `--mint` on `--bg` | 4.5:1 | 5.48:1 ✅ | 12.38:1 ✅ |
| error status line | `--error` on `--bg` | 4.5:1 | 6.47:1 ✅ | 6.82:1 ✅ |
| host name / fold arrow on the blocked-elsewhere yellow | `--bright` on `--tint-external` | 4.5:1 | 14.56:1 ✅ | 5.24:1 ✅ |
| rules row to fix: text / field outline | `--bright` on `--error-tint` | 4.5:1 | 14.83:1 ✅ | 15.71:1 ✅ |
| rules row to fix: red outline | `--error` on `--error-tint` | 3:1 | 5.08:1 ✅ | 5.68:1 ✅ |
| rules sheet: field text / outline on panels | `--bright` on `--surface` | 4.5:1 | 17.15:1 ✅ | 17.03:1 ✅ |
| placeholder | `--dim` on `--surface` | 4.5:1 | 5.52:1 ✅ | 6.89:1 ✅ |
| fold arrow on a plain host cell | `--bright` on `--surface` | 4.5:1 | 17.15:1 ✅ | 17.03:1 ✅ |
| links | `--link` on `--bg` | 4.5:1 | 6.70:1 ✅ | 10.46:1 ✅ |
| links on panels | `--link` on `--surface` | 4.5:1 | 6.09:1 ✅ | 9.45:1 ✅ |
| popup: Suspicious-site line | `--warn-text` on `--warn-tint` | 4.5:1 | 5.61:1 ✅ | 9.73:1 ✅ |
| popup: Dangerous-site line | `--block` on `--danger-tint` | 4.5:1 | 5.29:1 ✅ | 6.48:1 ✅ |
| block text | `--block` on `--bg` | 4.5:1 | 6.47:1 ✅ | 6.82:1 ✅ |
| in safer regions | `--mint` on `--surface` | 4.5:1 | 4.98:1 ✅ | 11.17:1 ✅ |
| warning: Go back | `--on-choice` on `--choice-safe` | 4.5:1 | 8.28:1 ✅ | 10.83:1 ✅ |
| warning: Always allow | `--on-choice` on `--choice-risky` | 4.5:1 | 6.73:1 ✅ | 8.00:1 ✅ |
| warning: Continue once | `--choice-careful-text` on `--choice-careful-bg` | 4.5:1 | 7.79:1 ✅ | 10.27:1 ✅ |
| warning: suspect score text | `--sev-suspect` on `--bg` | 4.5:1 | 5.18:1 ✅ | 8.34:1 ✅ |
| warning: phishing score text | `--sev-phishing` on `--bg` | 4.5:1 | 6.47:1 ✅ | 6.82:1 ✅ |
| warning dialog on the backdrop (outline) | `--sev-suspect` on `--backdrop` | 3:1 | 3.51:1 ✅ | 8.75:1 ✅ |
| download: safe | `--risk-safe` on `--bg` | 4.5:1 | 5.48:1 ✅ | 9.82:1 ✅ |
| download: questionable | `--risk-questionable` on `--bg` | 4.5:1 | 6.70:1 ✅ | 7.42:1 ✅ |
| download: suspicious | `--risk-suspicious` on `--bg` | 4.5:1 | 5.02:1 ✅ | 11.30:1 ✅ |
| download: malicious | `--risk-malicious` on `--bg` | 4.5:1 | 6.47:1 ✅ | 6.82:1 ✅ |
| download: safe on panels | `--risk-safe` on `--surface` | 4.5:1 | 4.98:1 ✅ | 8.86:1 ✅ |
| download: malicious on panels | `--risk-malicious` on `--surface` | 4.5:1 | 5.88:1 ✅ | 6.16:1 ✅ |
| download: VirusTotal link on panels | `--vt-accent` on `--surface` | 4.5:1 | 6.44:1 ✅ | 9.62:1 ✅ |
| level 1 as small text (labels) | `--level-1-text` on `--bg` | 4.5:1 | 7.13:1 ✅ | 10.83:1 ✅ |
| level 1 as text on panels | `--level-1-text` on `--surface` | 4.5:1 | 6.48:1 ✅ | 9.77:1 ✅ |
| text on the level 1 fill (buttons, pressed switch, lock, Add) | `--on-level-1` on `--level-1` | 4.5:1 | 7.13:1 ✅ | 10.83:1 ✅ |
| level 2 as small text (labels) | `--level-2-text` on `--bg` | 4.5:1 | 6.70:1 ✅ | 10.46:1 ✅ |
| level 2 as text on panels | `--level-2-text` on `--surface` | 4.5:1 | 6.09:1 ✅ | 9.45:1 ✅ |
| text on the level 2 fill (buttons, pressed switch, lock, Add) | `--on-level-2` on `--level-2` | 4.5:1 | 10.46:1 ✅ | 10.46:1 ✅ |
| level 3 as small text (labels) | `--level-3-text` on `--bg` | 4.5:1 | 18.87:1 ✅ | 12.32:1 ✅ |
| level 3 as text on panels | `--level-3-text` on `--surface` | 4.5:1 | 17.15:1 ✅ | 11.12:1 ✅ |
| text on the level 3 fill (buttons, pressed switch, lock, Add) | `--on-level-3` on `--level-3` | 4.5:1 | 12.32:1 ✅ | 12.32:1 ✅ |
| level 4 as small text (labels) | `--level-4-text` on `--bg` | 4.5:1 | 18.87:1 ✅ | 8.34:1 ✅ |
| level 4 as text on panels | `--level-4-text` on `--surface` | 4.5:1 | 17.15:1 ✅ | 7.53:1 ✅ |
| text on the level 4 fill (buttons, pressed switch, lock, Add) | `--on-level-4` on `--level-4` | 4.5:1 | 6.73:1 ✅ | 8.34:1 ✅ |
| level 5 as small text (labels) | `--level-5-text` on `--bg` | 4.5:1 | 6.47:1 ✅ | 6.82:1 ✅ |
| level 5 as text on panels | `--level-5-text` on `--surface` | 4.5:1 | 5.88:1 ✅ | 6.16:1 ✅ |
| text on the level 5 fill (buttons, pressed switch, lock, Add) | `--on-level-5` on `--level-5` | 4.5:1 | 6.47:1 ✅ | 6.82:1 ✅ |
| count / host name / header on the level-allow tint | `--bright` on `--tint-allow` | 4.5:1 | 12.37:1 ✅ | 7.41:1 ✅ |
| fold arrow on the level-allow tint | `--bright` on `--tint-allow` | 4.5:1 | 12.37:1 ✅ | 7.41:1 ✅ |
| count, name, header text, fold arrow on your dark allow fill | `--on-status` on `--status-allow` | 4.5:1 | 6.57:1 ✅ | 10.62:1 ✅ |
| dashed temporary outline on your dark allow fill | `--on-status` on `--status-allow` | 3:1 | 6.57:1 ✅ | 10.62:1 ✅ |
| count / host name / header on the level-block tint | `--bright` on `--tint-block` | 4.5:1 | 11.03:1 ✅ | 9.29:1 ✅ |
| fold arrow on the level-block tint | `--bright` on `--tint-block` | 4.5:1 | 11.03:1 ✅ | 9.29:1 ✅ |
| count, name, header text, fold arrow on your dark block fill | `--on-status` on `--status-block` | 4.5:1 | 4.94:1 ✅ | 7.01:1 ✅ |
| dashed temporary outline on your dark block fill | `--on-status` on `--status-block` | 3:1 | 4.94:1 ✅ | 7.01:1 ✅ |

(History: the single dark theme's verified values, 4.7.5–5.3.0, are the dark halves of the tokens above.)

## Borders as dividers vs. components

`--border` and `--border-2` fail the 3:1 component bar in both themes, and that's fine: every current use is a
decorative divider (`.card`, `.prot-group`, `.tab-bar` underline,
`.color-preview` swatch edge) — none of them is the *only* way a user
tells two things apart; a label, fill, or state always carries that too.
Neither token should be used as the sole signal for something that
actually needs 3:1 (e.g. a border that is itself the only indication a
control is focused or disabled) — if that need comes up, verify a new
value against this same bar before using either token for it.

## Regression checklist

Before shipping a new color token or a new use of an existing one:
- [ ] Is it used **as text**? If yes, compute its ratio against the
      *actual* background it sits on (not just `--bg`/`--surface` in the
      abstract) and clear 4.5:1 (or 3:1 only if genuinely large/bold).
- [ ] Is it a **solid-fill button background**? Check the fill against
      both black and white text directly — don't assume white is safer
      just because the fill is dark-mode-bright.
- [ ] Is it a **border**? Decide first whether it's decorative or the
      sole carrier of a meaningful distinction; only the latter needs 3:1.
- [ ] If a token is already verified safe for a purpose (`--dim` for
      de-emphasized text, `var(--bg)` for text-on-bright-fill), reuse it
      rather than picking a new value — one proven value per role, shared
      across the whole extension, not a fresh guess per site.
- [ ] 6.0.0: a new colour goes into `ui/theme.css` with BOTH values, and its text/background pair into
      `tools/check-contrast.mjs` PAIRS — the check must pass in the light and the dark theme.
