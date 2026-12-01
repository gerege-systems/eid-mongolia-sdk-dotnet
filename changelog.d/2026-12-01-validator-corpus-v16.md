### Changed — PDF гарын үсгийн шалгалт ба PDF-ийн бүтцийн шалгалт хатуурсан (Go reference v0.33.0, validate corpus v16)

Нийтийн API өөрчлөгдөөгүй. CA болон eID клиентүүдийн гаргасан баримт өмнөх шигээ шалгагдана. Бусад зарим баримт одоо
`PDF_INVALID` болох, эсвэл доорх байдлаар өөр тайлантай болно. `ValidatePdfAsync`-ийн conformance корпус v16 (112 тохиолдол;
өмнөх 80 тохиолдол өөрчлөгдөөгүй) — тохиолдол бүрийн тайлан Go-ийнхтэй deep-equal.

**Өөрчлөгдсөн дүгнэлт (`ValidatePdfAsync`, `CompleteAsync`-ийн OCSP/CRL цуглуулалт):**

- **CRL-ийн хүрээ:** CRL нь гэрчилгээг хамарсан үед л тооцогдоно (RFC 5280 §6.3.3).
  - Олгогч `cRLSign`-тэй байх ёстой.
  - Issuing Distribution Point: user-only, CA-only, attribute-only хүрээг баримтална; distributionPoint нэр гэрчилгээний CRL
    Distribution Points-тэй таарах ёстой; indirect CRL ашиглагдахгүй.
  - Үл мэдэх critical өргөтгөлтэй CRL эсвэл мөр ашиглагдахгүй.
  - Delta CRL, `onlySomeReasons`, reasons-аар хязгаарлагдсан distribution point нь `revoked` харуулж болно, хэзээ ч `good` биш.
- **Delegated OCSP responder:** responder нь гэрчилгээний олгогчийн гаргасан, `id-kp-OCSPSigning` ба `id-pkix-ocsp-nocheck`-тэй,
  хариуны producedAt-д хүчинтэй байх ёстой. Эс бөгөөс хариуг тоохгүй — үр дүн `revocation_unavailable` байж болно.
- **TSA-ийн цуцлалт:** цагийн тэмдгийн TSA гэрчилгээг гарын үсэг зурагчийнхтай ижил эх сурвалжаас, цагийн тэмдгийн цагт шалгана
  (олгогч нь eID-ийн 04/05 байх шаардлагагүй).
  - Цагийн тэмдгээс ХОЙШ affiliationChanged, superseded эсвэл cessationOfOperation шалтгаанаар цуцлагдсан: цагийн тэмдэг хүчинтэй.
  - Цагийн тэмдгийн үед / өмнө, эсвэл өөр шалтгаанаар (эсвэл шалтгаангүй) цуцлагдсан: цагийн тэмдэгт итгэхгүй
    (`timestamp_invalid`, гарын үсгийг шалгах цагаар үнэлнэ).
  - Төлөв тогтоогдоогүй: `revocation_unavailable`.
  - Олон нотолгоо нэгтгэгдэнэ: хамгийн эрт цаг, аль нэг нь түлхүүр алдагдсан төрлийн шалтгаантай бол тэр шалтгаан.
- **OCSP `unknown`:** онлайн OCSP-ийн `unknown` хариу нь хариугүйтэй адил — дараагийн URL, дараа нь CRL, дараа нь баримтын DSS
  (гарын үсэг зурагч, CA, TSA-д ижил).
- **Уншигч аюулгүй уншиж чадахгүй DSS stream-ийг алгасна:** stream-ийн толь нь
  - `/Length`, `/Filter` эсвэл `/DecodeParms`-ээрээ object stream руу заасан;
  - `/Filter` эсвэл `/DecodeParms`-д шууд бус лавлагаатай;
  - decode predictor-тэй;
  - эсвэл шууд бус `/Length` объект нь 4 KiB-аас их

  бол тэр DSS-ийн зүйл байхгүйтэй адил (үр дүн `revocation_unavailable` эсвэл LTV дутуу байж болно). ISO 32000-оос санаатайгаар
  хатуу. Ижил дүрмээр `Prepare` ийм e-Seal дардасны stream-ийг (`PDF_INVALID`) татгалзаж, `CompleteAsync` ийм хуучин DSS
  stream-ийг агуулгаар давхардал гэж танихгүй (Go-той ижил байт бичнэ).

**Шинээр татгалзагдах баримт (`PDF_INVALID`; `Prepare`, `SuggestPlacement`, `CompleteAsync`, `ValidatePdfAsync`):**

- **Object stream:** бүх object stream-ийн (толгойн хос)²-ийн нийлбэр 2^25-аас их (нэг object stream-д ≤ 5 792 гишүүн; өмнө
  ~9 070); задлалтын ажил 2^33-аас их (гишүүн бүрийг олохын тулд задлах байт + 32 × шахсан байт); өмнөх дамжлагын хил
  Σ хос × урт ≤ 2^30 хэвээр; xref-ийн заасан `/Type /ObjStm` stream `/Extends`-тэй.
- **Predictor-ийн параметр:** ямар ч stream-ийн `/DecodeParms` `/Columns` шууд бүхэл 1…2^20 биш (xref stream-д 1…64), эсвэл
  `/Predictor`, `/Columns`, `/DecodeParms` массивын элемент лавлагаа.
- Trailer-ийн `/Size` сөрөг (Go-ийн уншигч энд унадаг; өмнө нь .NET хүлээн авдаг байв).

**Мэдэгдэж буй хязгаар:** нэг их том баримт (200 гишүүнтэй object stream-д 55 000-аас олон элементтэй tag-тэй баримт) Go-ийн
PDF уншигч object stream-ийг нэг удаа задалж индексжүүлэх хүртэл `PDF_INVALID` болно (Go-той ижил дүгнэлт).

**CA операторт:** ашиглахаа больсон цагийн тэмдгийн TSA гэрчилгээг superseded (4) эсвэл cessationOfOperation (5) шалтгаанаар
цуцалж ажлаас гаргана (RFC 3161 §4). keyCompromise, unspecified эсвэл шалтгаангүй цуцалбал тэр TSA-ийн гаргасан бүх цагийн тэмдэг
итгэлгүй болно.

### Security — PDF уншигчийн санах ой

- Сонгодог xref хүснэгтийн дэд хэсгийн эхлэл (жишээ нь `8000000 1`) хүснэгтийг 2^23 мөр хүртэл (~256 MiB) өсгөдөг байсныг
  засав: мөрүүдийг сийрэг цуглуулж, trailer-ийн `/Size`-аар тасална (тайлан өөрчлөгдөхгүй).
- Нэг баримтын inflate төсөв (256 MiB) хэтэрвэл object stream-ийн толгойн шалгалт (PRECHECKS #2b) «уншигдахгүй» гэж алгасахгүй —
  `PDF_INVALID` (Go-ийн ажлын хязгаартай адил fail-closed).

- **Хаана:** `src/GeregeSystems.EidMongolia.Pades/Validation/{ValRevocation,Evaluate,Extract}.cs`,
  `Pdf/{Structure,StreamGuard,PdfDocument,PdfObjects,Dss}.cs`, `Prechecks.cs`, `Crypto/{Ltv,Ocsp,Revocation}.cs`;
  корпус `testdata/pades-validate` = Go `571b39d` (`build/go-sdk-validate.ref`); тест `ValidatorV16Tests.cs` (CRL-ийн хүрээ,
  delegated responder, нэгтгэл, TSA-ийн шалтгаан, predictor `/Columns`, ObjStm хос², `/Extends`, StreamGuard, xref хүснэгт),
  `ValidatePdfCorpusTests` (112 тохиолдол).
- **Шалгалт:** PR-ийн CI.
