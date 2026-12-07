### validate: hybrid-reference PDF (`/XRefStm`) дэмжлэг

- **Өмнө:** classic trailer-т `/XRefStm` бүхий (Word г.м.) PDF-ийг `ValidatePdf`-ийн revision шинжилгээ (`PdfView.Open`)
  бүхэлд нь syntax алдаагаар татгалздаг байсан — mobile signer ийм файлд гарын үсэг зурдаг тул «зурсан, дараа нь
  хүчингүй» (гарын үсгийн дараах өөрчлөлт гэж тооцогдоно).
- **Одоо:** ISO 32000-1 §7.5.8.4-ийн дагуу хүснэгт эхэлж, хүснэгтэд байхгүй/free дугаарыг xref stream-ээс нийлүүлнэ
  (CA validator-ийн reference хэрэгжүүлэлтийн 1:1 port, дүрэм R1–R5). Хүснэгт ба stream-д ижил дугаар өөр мөрөөр
  ашиглагдвал, `/XRefStm` файлын гадна/xref stream биш/гинжийн өөр хэсэгтэй давхцсан, эсвэл stream-ийн free мөр хуучин
  объект нуувал татгалзана. Гарын үсгийн дараах hybrid хэсгийн stream-ийн мөрүүд хүснэгтийн мөртэй ижил шалгагдана;
  own профайл (prod) нэмэгдсэн хэсэгт `/XRefStm`-ийг зөвшөөрөхгүй. `/Encrypt` татгалзалт хэвээр. API өөрчлөлтгүй.
- **Яагаад:** Office-ийн hybrid файлууд хүчинтэй боловч shadow (хуучин/шинэ уншигч өөр объект харах) халдлагыг
  нээхгүй байх. Дүрэм: ca-eidmongolia-mn `docs/specs/hybrid-xref.md`.
- **Хаана:** `src/GeregeSystems.EidMongolia.Pades/Validation/PdfObj.cs` (`Hybrid`, `XrefStream`, `PdfView.Open`),
  `Validation/Revisions.cs` (`Structure`), `tests/GeregeSystems.EidMongolia.Pades.Tests/HybridXrefTests.cs`,
  `testdata/hybrid-xref/` (CA репогийн fixture-ийн байт-ижил хуулбар + README, `gen.py`).
- **Шалгасан:** PR-ийн CI (`HybridXrefTests`: 01/02/04 нээгдэнэ, 03/05/06/09 syntax, 02 = зөвхөн 1 гарын үсэг,
  07/08 = өөрчлөлт); локалд build/test ажиллуулаагүй, fixture-ийн SHA-256 эх хувьтай тулгасан.
