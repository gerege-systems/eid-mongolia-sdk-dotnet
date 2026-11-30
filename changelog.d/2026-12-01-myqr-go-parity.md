### Security — «Миний QR»: Go reference-тэй ижил шийдвэр, хатуу JSON (`EidQr.VerifyAsync`)

QR presentation (иргэний өөрийн QUALIFIED SIGN түлхүүрээр зурсан JWS + x5c; payload-ийг CA угсардаг)-ийн задлал ба гинжийн
шалгалт Go SDK-ийн (хатуу JSON-той хувилбар) `verifyQR` / `qrChain`-тэй ижил шийдвэр, ижил алдааны кодтой. Дүрэм бүрийн
хүснэгт PR-д.

- **Гинж:** Go `x509.Verify`-ийн замын угсралт (`GoChains`: backtracking, бүх зам; AKI/SKI зөвхөн эрэмбэ — өмнө нь AKI ≠ SKI
  бол хүчинтэй олгогчийг алгасдаг байв); олгогчийн allowlist-ийг олдсон олгогчийн SKI (алга бол RFC 5280 арга 1)-ээр —
  SKI-гүй олгогчийн үед навчны өөрөө бичсэн AKI-д итгэдэг байсныг хасав; x5c[1]-ийн сул RSA түлхүүр (замд ороогүй ч)
  → `QR_CHAIN_INVALID`; qcStatements-ийг Go `encoding/asn1`-ийн дүрмээр.
- **base64url** (header, payload, гарын үсэг) canonical байх ёстой — ашиглагдаагүй сүүлийн битүүд тэг биш бол татгалзана.
- **Цаг:** `iat` / `exp`-ийн int64 арифметик Go-тойгоо ижил — хол өнгөрсөн `exp` overflow болж хүчинтэй мэт харагдах боломжтой
  байсныг засав (`QR_EXPIRED`); `aud`-ийг Go `strings.EqualFold`-оор (`ToLowerInvariant` нь жишээ нь U+0130-ийг `i`-тэй
  тэнцүүлдэг байв).
- **JSON** (шинэ `QrJson`, зөвхөн QR): бүх байт хатуу UTF-8 (үл мэдэх claim дотор ч); давхардсан гишүүн header / payload /
  `data` / `fields`-ийн түвшинд татгалзана; хос үүсгээгүй surrogate escape хаана ч хүлээн авагдахгүй (уншсан байрлалд
  0.18.0-тай ижил код, үл мэдэх claim дотор `QR_JWS_MALFORMED`); гүн ≤ 64 (гадна объект орно), шалгагч iterative; BOM хоосон
  зай биш; `fields`-ийн түлхүүр CA-ийн `checkMyQRKey`-тэй ижил (U+FFFD хориотой). `QrResult.Claims`-ийн `GetString` /
  `JsonProperty.Name` хүлээн авсан ямар ч QR дээр throw хийхгүй.
- **Regex:** `$` нь .NET-д төгсгөлийн `"\n"`-ийн өмнө таардаг байсан — `SegRe` (`jws + "\n"` 1-р алхмыг давж гинж, OCSP
  хүртэл явдаг), `SourceRe` (`"dan\n"`), `TokenRe`, мөн тамганы бүртгэлийн `SealRegisterRules` (`DocId`, `Org`, `Hex64`) → `\z`.

### Changed — интеграторт нөлөөлөх

- **Итгэлийн тохиргоо одоо дуудлага бүрд шалгагдана:** `QrTrust`-ийн `Anchors` / `Intermediates`-д сул RSA түлхүүртэй
  (< 2048 бит, тэгш эсвэл < 3 exponent) гэрчилгээ, эсвэл хоосон / hex биш `AllowedIssuerSkis` мөр байвал `EidQr.VerifyAsync`
  (ба `EidClient.Qr`-ийн `ResultAsync` / `CheckAsync` / `VerifyAsync`) JWS-ийг шалгахаас өмнө `ArgumentException` шиднэ (өмнө
  нь `QR_CHAIN_INVALID` эсвэл чимээгүй үл тоомсорлодог байв). Засах: trust pool-оос сул гэрчилгээг хасаж, SKI-г hex-ээр (`:`
  ба зай зөвшөөрнө) өгнө. Анхдагч (шигтгэсэн) итгэлд нөлөөлөхгүй.
- CA-ийн гаргасан хүчинтэй QR (header яг alg/typ/x5c, `iss` байгаа, `photo` байхгүй бол орхигдсон) өмнөх шигээ хүлээн
  авагдана (`testdata/myqr_vectors.json`). Нийтийн API-д гишүүн хасагдаагүй (CI compat job).
- **Хаана:** `Qr/EidQr.cs`, шинэ `Qr/QrJson.cs`, `SealRegister.cs` (regex); `X509.cs` (`ParsedCert.Version`), `Validator.cs`
  (`HasUnhandledCritical`); тест `QrGoParityTests` (дүрэм тус бүр эерэг / сөрөг), `QrTests`.
- **Шалгасан:** PR CI (windows + ubuntu, net8.0 / net10.0). Локалд dotnet ажиллуулаагүй. Хувилбар: 0.18.1 (гурван багц lockstep).
