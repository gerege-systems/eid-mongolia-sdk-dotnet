### Docs — no reference to the CA's `/v3/validate/pdf`

- **What:** READMEs (mn, en, zh-CN) and the XML docs of `EidPades.ValidatePdfAsync` / `PdfReport` no longer point RPs to the
  CA's `POST /v3/validate/pdf`; the report is described as the same JSON as the Go / TS SDKs.
- **Why:** the CA removed the public endpoint on 2026-12-03.
- **Scope:** docs/comments only — no code, API or version change.
- **Checked:** diff review, `git grep validate/pdf` (remaining: internal port notes, test-corpus README, CHANGELOG history).
