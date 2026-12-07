### validate: hybrid-reference PDF (`/XRefStm`) дэмжлэг

- **Өмнө:** classic trailer-т `/XRefStm` бүхий (Word г.м.) PDF-ийг `ValidatePdf`-ийн revision шинжилгээ (`PdfView.Open`)
  бүхэлд нь syntax алдаагаар татгалздаг байсан — mobile signer ийм файлд гарын үсэг зурдаг тул «зурсан, дараа нь
  хүчингүй» (гарын үсгийн дараах өөрчлөлт гэж тооцогдоно). Signer-ийн уншигч (`PdfDocument`, Prepare/Seal ба Extract)
  `/XRefStm`-ийг огт уншдаггүй тул зөвхөн stream-д (ObjStm дотор) байгаа объектыг (Root, хуудасны мод, фонт) харахгүй, зөрчилтэй
  hybrid файлд ч гарын үсэг зурдаг байсан.
- **Одоо:** ISO 32000-1 §7.5.8.4-ийн дагуу хүснэгт эхэлж, хүснэгтэд байхгүй/free дугаарыг xref stream-ээс нийлүүлнэ
  (CA validator-ийн reference хэрэгжүүлэлтийн port, ca-eidmongolia-mn PR #133 `b25c8a42`, дүрэм R1–R5). Татгалзана:
  `/XRefStm` файлын гадна/xref stream биш; stream-ийн толинд Type/Size/W/Index/Length/Filter/DecodeParms/Prev-ээс өөр
  түлхүүр эсвэл trailer-ийнхээс өөр `/Prev`; хэсэг ба stream-ийн зай алгассан эхлэл давтагдах; хүснэгт ба stream-д ижил
  дугаар өөр мөрөөр (R2); stream-ийн free мөр хуучин объект нуух (R4); ашиглагдаж буй дугаар эсвэл ObjStm-ийн агуулагч
  эцсийн `/Size`-аас их; xref stream-ийн мөрийн хязгаар (үе ≤ 65535, агуулагч/дараалал < 2^23). Гарын үсгийн дараах аль ч
  xref хэсэгт `/XRefStm` байвал бүх профайлд өөрчлөлт (R5). Signer-ийн уншигч (`PdfDocument`) ижил дүрмээр нийлүүлж (stream-д
  л байгаа объект харагдана), validator-ийн татгалзах файлыг гарын үсэг зурахаас өмнө PDF_INVALID-аар татгалзана; hybrid
  суурин дээрх манай revision classic хүснэгт + `/Prev`, `/XRefStm`-гүй. `/Encrypt` татгалзалт хэвээр. API өөрчлөлтгүй.
- **Яагаад:** Office-ийн hybrid файлууд хүчинтэй боловч shadow (хуучин/шинэ уншигч өөр объект харах) халдлагыг
  нээхгүй байх. Дүрэм: ca-eidmongolia-mn `docs/specs/hybrid-xref.md`.
- **Хаана:** `src/GeregeSystems.EidMongolia.Pades/Validation/PdfObj.cs` (`Hybrid`, `XrefStream`, `PdfView.Open`),
  `Validation/Revisions.cs` (`Structure`), `Pdf/PdfDocument.cs` (`MergeXrefStm`, `CheckXrefStmFree`),
  `tests/GeregeSystems.EidMongolia.Pades.Tests/{HybridXrefTests,SealTests}.cs`,
  `testdata/hybrid-xref/` (CA репогийн fixture-ийн байт-ижил хуулбар + README, `gen.py`).
- **Шалгасан:** PR-ийн CI (`HybridXrefTests` — README-ийн дүн: validator 01/02/04/07 нээгдэнэ, 03/05/06/08/09/10–15
  syntax, 02 = зөвхөн 1 гарын үсэг өргөн ба own профайлд, 07/08 = өөрчлөлт хоёр профайлд; уншигч 01/02/04/07-г нээж бусдыг
  татгалзана; 01 дээрх revision-ий хэлбэр; Extract 02-ийн гарын үсгийг олно; `SealOnHybridBaseValidatesLikeClassic` — 01
  дээр бүтэн B-LT тамга, ValidatePdf энгийн оролттой ижил); локалд build/test ажиллуулаагүй, fixture-ийг эх хувьтай
  байт-ижлээр тулгасан.
