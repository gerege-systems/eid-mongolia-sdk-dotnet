### validate: hybrid-reference PDF (`/XRefStm`) дэмжлэг

- **Өмнө:** classic trailer-т `/XRefStm` бүхий (Word г.м.) PDF-ийг `ValidatePdf`-ийн revision шинжилгээ (`PdfView.Open`)
  бүхэлд нь syntax алдаагаар татгалздаг байсан — mobile signer ийм файлд гарын үсэг зурдаг тул «зурсан, дараа нь
  хүчингүй» (гарын үсгийн дараах өөрчлөлт гэж тооцогдоно). Signer-ийн уншигч (`PdfDocument`, Prepare/Seal ба Extract)
  `/XRefStm`-ийг огт уншдаггүй тул зөвхөн stream-д (ObjStm дотор) байгаа объектыг (Root, хуудасны мод, фонт) харахгүй, зөрчилтэй
  hybrid файлд ч гарын үсэг зурдаг байсан.
- **Одоо:** ISO 32000-1 §7.5.8.4-ийн дагуу hybrid хэсгийн хүснэгтэд байхгүй дугаарыг xref stream-ээс нийлүүлнэ (Microsoft
  Word-ийн бодит хэлбэр нээгдэнэ; CA validator-ийн reference port, ca-eidmongolia-mn PR #133 `365324d1`, дүрэм R1–R8).
  Татгалзана: `/XRefStm` файлын гадна/xref stream биш; stream-ийн толинд Type/Size/W/Index/Length/Filter/DecodeParms ба
  trailer-ийнхтэй ижил Prev/Root/Info/ID-аас өөр түлхүүр, trailer-ээс их `/Size`; хэсэг ба stream-ийн зай алгассан эхлэл
  давтагдах; нэг хэсэгт хүснэгт ба stream зөрөх, хүснэгт free + stream ашиглагдаж буй (R2); stream-ийн free мөр хуучин объект
  нуух (R4); `/Size`-аас их дугаар/ObjStm агуулагч; мөрийн хязгаар (үе ≤ 65535, агуулагч/дараалал < 2^23); объект 0
  ашиглагдах, `1 N` subsection-ий эхний free мөр, үе 0 биш ObjStm агуулагч (R8). Гарын үсгийн дараах аль ч хэсэгт
  `/XRefStm` = өөрчлөлт бүх профайлд (R5); prod профайлд гарын үсгийн дараа Catalog ObjStm-д орохгүй. Signer-ийн уншигч
  (`PdfDocument`) ижил дүрмээр нийлүүлж, `Incremental.Open` (Prepare/Seal/DSS) validator-ийн xref кодоор (`PdfView.Open`)
  шалгаж validator-ийн татгалзах файлд гарын үсэг зурахгүй (PDF_INVALID); hybrid суурин дээрх манай revision classic хүснэгт +
  `/Prev`, `/XRefStm`-гүй. `/Encrypt` татгалзалт хэвээр. API өөрчлөлтгүй.
- **Яагаад:** Office-ийн hybrid файлууд хүчинтэй боловч shadow (хуучин/шинэ уншигч өөр объект харах) халдлагыг
  нээхгүй байх. Дүрэм: ca-eidmongolia-mn `docs/specs/hybrid-xref.md`.
- **Хаана:** `src/GeregeSystems.EidMongolia.Pades/Validation/PdfObj.cs` (`Hybrid`, `XrefStream`, `PdfView.Open`),
  `Validation/Revisions.cs` (`Structure`, `Catalog`), `Pdf/PdfDocument.cs` (`MergeXrefStm`, `CheckXrefStmFree`,
  `CheckHybridSize`), `Pdf/Incremental.cs` (`Open`),
  `tests/GeregeSystems.EidMongolia.Pades.Tests/{HybridXrefTests,SealTests}.cs`,
  `testdata/hybrid-xref/` (CA репогийн fixture-ийн байт-ижил хуулбар + README, `gen.py`; 31 — R9 predictor: `RejectsSyntax`, `SignerRefuses`).
- **Шалгасан:** PR-ийн CI (`HybridXrefTests` — README-ийн дүн: validator 01/02/04/07/24 нээгдэнэ, 03/05/06/08–23/25–27/29/30
  syntax, 28 нээгдэж 5 уншигдахгүй, 02 = зөвхөн 1 гарын үсэг өргөн ба own профайлд, 07/08 = өөрчлөлт хоёр профайлд; signer
  01/02/04/07/24-ийг нээж бусдыг татгалзана; Word суурин дээрх revision-ий хэлбэр; Extract 02-ийн гарын үсгийг олно;
  `SealOnHybridBaseValidatesLikeClassic` — 01 дээр бүтэн B-LT тамга, ValidatePdf энгийн оролттой ижил); локалд build/test
  ажиллуулаагүй, fixture-ийг эх хувьтай байт-ижлээр тулгасан.
