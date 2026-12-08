### Removed: `EidClient.ShareAsync` / `ShareInfoAsync` — гарын үсэгтэй файлыг имэйлээр

- **Өмнө:** `ShareAsync` (`POST /share`), `ShareInfoAsync` (discovery-ийн `share` блок), `DefaultShareTimeout`, `ShareRequest`,
  `ShareResult`, `ShareInfo`/`ShareFormat`/`ShareQuota`, `EidShareException`, `ShareErrorCodes`, `ShareReasons`,
  `ShareRecipientStatuses`, `RpRoutes.Share`, дотоод `EidHttp.PostBytesAsync`.
- **Одоо:** бүгд хасагдсан (breaking, 0.x minor). CA `POST /share`-ийг 2026-12-08-нд бүрэн устгасан (ca-eidmongolia-mn PR #152) —
  дуудвал 404. `RpRoutes.All` 33 → 32.
- **Яагаад:** хэрэглэгчийн шийдвэр 2026-12-08 («байлгахгүй, шууд хас»).
- **Хаана:** `src/GeregeSystems.EidMongolia/{Share.cs (устсан),EidClient.cs,Routes.cs,Http.cs,Errors.cs,*.csproj}`,
  `tests/…/{ShareTests.cs (устсан),RouteTests.cs,OrganizationPersonTests.cs}`, README ×3 (Share мөр, дэмжлэгийн хүснэгт).
- **Шалгасан:** CI (локал build/test ажиллуулаагүй).
