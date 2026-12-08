# Programming principles — 3P Matrix

Since 2026-12-04 the programming principles of all Kees1958 extensions live in one place:
**[Shared_Extension_Utilities/principles](https://github.com/Kees1958/Shared_Extension_Utilities/tree/main/principles)**

- `FAMILY_RULES.md`: the owner's standing rules for every extension. Read first; it wins where a manual differs.
- `PROGRAMMING_PRINCIPLES.md`: the one full manual for every extension (merged 2026-12-04 from the 3PM-family and
  uBD manuals; 3P Matrix's numbers kept — Appendix A lists the few that changed, e.g. the old A10 is now A11).

## 3P Matrix's own rules
- UI look and texts: [`STYLE_GUIDE.md`](STYLE_GUIDE.md).
- Data lists are copied from Shared_Extension_Utilities with `tools/sync-shared-lists.mjs` (map: `tools/shared-lists.json`)
  and never edited here. The suite step `shared-lists` checks them.
