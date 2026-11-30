### Security — «Миний QR»: Go reference-ийн `verifyQR`-тэй дүрэм бүрээр тэнцүү (`EidQr.VerifyAsync`)

- **Юу:** QR presentation (JWS + x5c)-ийн задлал, гинжийн шалгалтыг Go SDK-ийн `verifyQR` / `qrChain`-тэй ижил шийдвэр,
  ижил алдааны кодтой болгосон (дүрэм бүрийн хүснэгт PR-д):
  - Гинж: Go `x509.Verify`-ийн замын угсралт (`GoChains`: backtracking, бүх зам; AKI/SKI зөвхөн эрэмбэ — өмнө нь AKI ≠ SKI
    бол хүчинтэй олгогчийг алгасдаг байв); олгогчийн allowlist-ийг олдсон олгогчийн SKI (алга бол RFC 5280 арга 1)-ээр —
    SKI-гүй олгогчийн үед навчны өөрөө бичсэн AKI-д итгэдэг байсныг хасав; x5c[1]-ийн сул RSA түлхүүр (замд ороогүй ч)
    → `QR_CHAIN_INVALID`; qcStatements-ийг Go `encoding/asn1`-ийн дүрмээр.
  - base64url (header, payload, гарын үсэг) canonical байх ёстой — ашиглагдаагүй сүүлийн битүүд тэг биш бол татгалзана
    (`Convert.FromBase64String` тэдгээрийг үл тоодог тул нэг гарын үсэг олон текстээр хүлээн авагдах боломжтой байв).
  - Цаг: `iat` / `exp`-ийн int64 арифметик Go-тойгоо ижил — хол өнгөрсөн `exp` `(exp + 60) × 1000`-д overflow болж
    хүчинтэй мэт харагдах боломжтой байсныг засав (`QR_EXPIRED`); `aud`-ийг Go `strings.EqualFold`-оор
    (`ToLowerInvariant` нь жишээ нь U+0130-ийг `i`-тэй тэнцүүлдэг байв).
  - JSON: Go encoding/json-ийн семантиктай шинэ `QrJson` (зөвхөн QR) — бүх байт хатуу UTF-8 (үл мэдэх claim дотор ч),
    давхардсан гишүүн header / payload / `data` / `fields`-ийн түвшинд татгалзана, гүн ≤ 10000 (iterative), BOM хоосон зай биш.
  - Итгэлийн тохиргоо (Go `NewValidator`): сул RSA түлхүүртэй anchor / intermediate, hex биш `AllowedIssuerSkis` →
    `ArgumentException` (JWS-ийг шалгахаас өмнө).
- **Go-той таарахын тулд зөөлөрсөн (Go-ийн зан):** хос үүсгээгүй surrogate escape (`\udc00`) алдаа биш, U+FFFD болно
  (`payload_lone_surrogate_key`, `data_lone_surrogate_field_key` кейс одоо OK); үл мэдэх claim-ийн утга гүн ≤ 10000
  (өмнө нь 64); qcStatement-ийн tag class-ийг шалгахгүй.
- **Нийтийн API өөрчлөгдөөгүй** (CI compat job). CA-ийн гаргасан хүчинтэй QR (header яг alg/typ/x5c, `iss` байгаа, `photo`
  байхгүй бол орхигдсон) өмнөх шигээ хүлээн авагдана (`testdata/myqr_vectors.json`).
- **Хаана:** `Qr/EidQr.cs`, шинэ `Qr/QrJson.cs`; `X509.cs` (`ParsedCert.Version`), `Validator.cs`
  (`HasUnhandledCritical`); тест `QrGoParityTests` (дүрэм тус бүр эерэг / сөрөг), `QrTests`.
- **Шалгасан:** PR CI (windows + ubuntu, net8.0 / net10.0). Локалд dotnet ажиллуулаагүй. Хувилбар: 0.18.1 (гурван багц lockstep).
