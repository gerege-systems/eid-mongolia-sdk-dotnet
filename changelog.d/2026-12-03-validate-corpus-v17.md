### Tests — validate conformance corpus v17 (124 cases)

- **What:** the vendored Go `pades/testdata/validate` corpus moves to v17 (Go eid-mongolia-sdk-go PR #90): 12 new
  unsigned cases — object-stream containers whose `/Length`, `/Filter` or `/DecodeParms` points into themselves, a
  container listed inside itself, two containers pointing into each other, an xref stream whose PNG predictor data is
  cut short or has a bad row tag, `/Columns 0` on a zlib bomb, xref `/W [0 0 0]`, a row total of 2^21 + 1, object
  number 2^23 (all `PDF_INVALID`), and 20 000 dictionaries referencing one 4 MiB member (`PDF_NO_SIGNATURE`). Every
  earlier case is unchanged.
- **Why:** pins the PDF reader hardening (gerege-systems/pdf v0.1.5) across the Go, TS, Java and .NET SDKs and the CA.
- **Scope:** test fixtures and the corpus pin only.
- **Checked:** CI (the validate corpus test, the fixture sync check).
