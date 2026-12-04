### Fixed — `Session.WaitForResultAsync` and `EidQrClient.ResultAsync` survive a cut long-poll (CA HA)

- **What:** when a `GET /session/{id}` long-poll fails with an `EidNetworkException` (connection cut, timeout) or an HTTP
  5xx `EidApiException` (502/503/504 especially), `WaitForResultAsync` now polls again after an exponential backoff with
  jitter — d = min(5 s, 0.5 s·2^(n−1)) for the n-th consecutive failure, waiting a random [d/2, d] — instead of throwing
  at once. The retries stay inside the wait's deadline (`MaxWait` / `ExpiresAt` + grace / discovery `sessionTtl`): when
  the next wait would reach it, the last error is thrown. The `CancellationToken` ends the wait at once
  (`OperationCanceledException`). 4xx (404 session not found, 400, 401, 403) and every other error are thrown without a
  retry; a COMPLETE result returns as before. `EidQrClient.ResultAsync` («My QR») applies the same rule to its own
  long-poll (`NETWORK_ERROR`, HTTP 5xx, a connection cut while reading the body); 410 `QR_PRESENTATION_GONE` and other 4xx
  are not retried. `PollAsync` / `CheckAsync` (one call) are unchanged. No API change.
- **Why:** the CA runs two app instances behind the proxy since 2026-12-03; when the instance behind a connection changes,
  the long-poll is cut and the RP saw a hard error in the middle of a session the citizen was still answering.
- **Where:** `src/GeregeSystems.EidMongolia/Session.cs`, `src/GeregeSystems.EidMongolia/Qr/EidQrClient.cs`,
  `tests/GeregeSystems.EidMongolia.Tests/{SessionTests,QrTests}.cs`.
- **Checked:** CI (`WaitRetriesCutConnection`, `WaitRetries5xx`, `WaitDoesNotRetry4xx`, `WaitRetryStopsAtDeadline`,
  `WaitRetryHonoursCancellation`, `PollBackoffIsBoundedWithJitter`, `ResultRetriesCutConnectionAnd5xx`,
  `ResultDoesNotRetry4xxAndStopsAtDeadline`). Same rule as Go eid-mongolia-sdk-go, TS and Java.
