### pades: сканнерын PDF-ийн `/DecodeParms [null 7 0 R]` хэлбэрийг хүлээн авна

- **Өмнө:** `/DecodeParms` массивын аль ч элемент лавлагаа байвал баримтыг `PDF_INVALID` гэж татгалздаг байв. Зарим сканнер
  (Xerox) зургийн толинд `/Filter [/FlateDecode /DCTDecode] /DecodeParms [null 7 0 R]` гэж бичдэг.
- **Одоо:** `/Filter` массивын ижил индекст зургийн кодек (`DCTDecode`, `JBIG2Decode`, `CCITTFaxDecode`, `JPXDecode`) шууд
  нэрээр байвал зөвшөөрнө. `FlateDecode`-ийн элемент, `/Filter` байхгүй эсвэл лавлагаатай, `/Predictor` `/Columns`-ийн
  лавлагаа, xref/object stream хэвээр татгалзагдана. API өөрчлөгдөөгүй.
- **Яагаад:** стандартад зөвшөөрөгдсөн хэлбэр; уншигч эдгээр кодекийг задалдаггүй тул predictor-ийн буфер хуваарилагдахгүй.
- **Хаана:** `src/GeregeSystems.EidMongolia.Pades/Pdf/Structure.cs`.
- **Мөн:** уншигч (`PdfDocument.Resolve`) object stream-ийн толгойн лавлагааны мөчлөг, 64-өөс урт гинжид алдаа өгнө (өмнө нь stack overflow процессыг
  зогсоож болох байсан).
- **Шалгасан:** `ValidatorV16Tests.ImageParmsReference` (23 тохиолдол, 4 SDK-д ижил жагсаалт), CI.
