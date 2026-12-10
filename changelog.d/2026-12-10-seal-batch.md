### Added: `client.Seal.SealBatchAsync` — `POST /seal/{orgEtsi}/batch`

- **Өмнө:** байгууллагын тамга digest бүрд тусдаа `SealAsync` (1 digest = 1 HTTP хүсэлт).
- **Одоо:** `SealBatchAsync(orgEtsi, IReadOnlyList<SealBatchItem>)` → `SealBatchResult` (`Signatures[i]` = `items[i]`, гэрчилгээ нэг удаа).
  1–`SealService.MaxSealBatch` (100) item client-side шалгана (`SealAsync`-тэй ижил digest/hash/docId·revIndex дүрэм, алдаа `items[i]: …`);
  гарын үсэг бүрийг хариуны e-Seal гэрчилгээгээр өөрийнх нь digest дээр шалгана. Шинэ: `RpRoutes.SealBatch` (`All` 32 → 33),
  `EidErrorCodes.SealBatchTimeout` (503 `SEAL_BATCH_TIMEOUT`, `Retryable`). 400 `items[i]` нь `EidRequestInvalidException`, 429 хязгаар digest бүрээр (300/мин).
- **Яагаад:** CA 2026-12-10-нд production-д нээсэн (ca-eidmongolia-mn PR #167); discovery `seal.seal_batch`.
- **Хаана:** `src/GeregeSystems.EidMongolia/{Seal.cs,Routes.cs,Errors.cs}`, `tests/…/{SealBatchTests.cs,RouteTests.cs}`, README ×3.
- **Шалгасан:** CI (локал build/test ажиллуулаагүй).
