using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace GeregeSystems.EidMongolia.Pades.Pdf;

// Харагдах гарын үсэг — APPEARANCE_SPEC.md (pades-client/1), Go reference core/appearance.go-ийн 1:1 порт.
// Widget нь сонгосон хуудсан дээр /Rect-тэй, /AP /N нь шахалтгүй form XObject (verify хуудасны фонт, өөрийн QR).
// Бүх урт/координат 1/100 pt-ийн БҮХЭЛ тоо (h100): бичихдээ Num100.

/// <summary>Харагдах гарын үсгийн байршил/хэмжээ/хуудас буруу эсвэл бичвэр багтахгүй (REQUEST_INVALID).</summary>
internal sealed class AppearanceException : Exception
{
    public AppearanceException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>
/// SignatureRevision.Prepare-ийн харагдах оролт: байршил (харагдах хуудасны орон зайд, h100) ба бичвэр. Page — 1-ээс,
/// шийдэгдсэн (0 биш); Date — «YYYY-MM-DD HH:MM (+08)»; Url — https://ca.eidmongolia.mn/verify/&lt;docID&gt;/&lt;revIndex&gt;;
/// Exact — <c>appearance.exact</c> (PLACEMENT_SPEC.md §6a): never moved, the scan only sets the status.
/// Seal — байгууллагын тамганы дардас (APPEARANCE_SPEC.md §6): гарын үсэг зурагчийн гэрчилгээ e-Seal үед л (§6.1); Url-тэй
/// бол QR-тэй тамга (§6.5), хоосон бол QR-гүй (§6.2).
/// </summary>
internal sealed record Visible(int Page, long X, long Y, long W, long H, string Name, string Role, string Lang, string Date, string Url, bool Exact = false,
    bool Seal = false);

/// <summary>
/// W, H — харагдах (эргүүлэлтийн дараах) өргөн, өндөр, h100; Rotate — 0 | 90 | 180 | 270. Seal — тамганы дардас
/// (APPEARANCE_SPEC.md §6): SealLabels, Role үл тооно. <c>Content(…, sealQr)</c>-ийн sealQr үгүй бол QR-гүй (§6.2), эс бөгөөс
/// иргэний дардасны бүтэц (§3) — QR, /EIDVerify BDC — тамганы label-тай, үүргийн мөргүй (§6.5).
/// </summary>
internal sealed record AppearanceParams(long W, long H, int Rotate, string Name, string Role, string Lang, string Date, string Url, bool Seal = false);

internal static class SignatureAppearance
{
    private const long Pad = 400, Gap = 400, MinModule = 100;
    private const int MaxSize = 11, MinSize = 7, BodyDelta = 2, Leading = 125, Descent = 25, MaxLines = 2, MaxDepth = 32;

    /// <summary>Өргөн/өндрийн дээд хэмжээ (14400 pt), h100.</summary>
    public const long MaxSide = 1440000;

    private static readonly Dictionary<string, string> Labels = new(StringComparer.Ordinal)
    {
        ["mn"] = "eID Mongolia-аар зурсан",
        ["en"] = "Signed with eID Mongolia",
    };

    /// <summary>Тамганы дардасны 2 дахь мөр (APPEARANCE_SPEC.md §6.2).</summary>
    private static readonly Dictionary<string, string> SealLabels = new(StringComparer.Ordinal)
    {
        ["mn"] = "eID Mongolia-аар тамгалсан",
        ["en"] = "Sealed with eID Mongolia",
    };

    /// <summary>pt → h100: floor(v × 100 + 0.5).</summary>
    public static long Round100(double v) => (long)Math.Floor(v * 100 + 0.5);

    /// <summary>h100 → PDF тоо: «N», «N.d», «N.dd» (төгсгөлийн тэггүй), сөрөгт «-».</summary>
    public static string Num100(long v)
    {
        var sign = "";
        if (v < 0)
        {
            sign = "-";
            v = -v;
        }
        var s = sign + (v / 100).ToString(CultureInfo.InvariantCulture);
        long f = v % 100;
        if (f != 0)
            s += f % 10 == 0 ? "." + (f / 10).ToString(CultureInfo.InvariantCulture) : "." + f.ToString("00", CultureInfo.InvariantCulture);
        return s;
    }

    private static (string Cm, long Bw, long Bh) Rotation(int rot, long w, long h) => rot switch
    {
        0 => ("", w, h),
        90 => ("0 1 -1 0 " + Num100(h) + " 0 cm", h, w),
        180 => ("-1 0 0 -1 " + Num100(w) + " " + Num100(h) + " cm", w, h),
        270 => ("0 -1 1 0 0 " + Num100(w) + " cm", h, w),
        _ => throw new AppearanceException("/Rotate " + rot.ToString(CultureInfo.InvariantCulture)),
    };

    private sealed record Line(int Font, int Size, string Color, string Text);

    /// <summary>Form XObject-ийн content stream (APPEARANCE_SPEC.md §3).</summary>
    /// <remarks>
    /// sealQr — QR-тэй тамганы дардас (APPEARANCE_SPEC.md §6.5: иргэний дардасны бүтэц, тамганы шошго, үүргийн мөргүй; Go
    /// core.AppearanceContent: Seal + URL). Бичигч (SignatureRevision, golden v13) ба ValidatePdf (OwnAppearance) хоёулаа
    /// <c>Seal &amp;&amp; Url != ""</c> үед тавина; эс бөгөөс Seal бол QR-гүй тамга (§6.2).
    /// </remarks>
    public static byte[] Content(AppearanceParams p, PageFont reg, PageFont bld, bool sealQr = false)
    {
        if (p.Seal && !sealQr) return SealContent(p, reg, bld);
        if (p.Seal) p = p with { Role = "" };
        if (!(p.Seal ? SealLabels : Labels).TryGetValue(p.Lang, out var label)) throw new AppearanceException("хэл " + p.Lang);
        if (!VerifyPage.AsciiUrl(p.Url)) throw new AppearanceException("URL ASCII биш");
        if (p.W <= 0 || p.H <= 0 || p.W > MaxSide || p.H > MaxSide) throw new AppearanceException("хэмжээ");
        bool[][] m;
        try
        {
            m = Qr.Encode(Encoding.ASCII.GetBytes(p.Url));
        }
        catch (ArgumentException e)
        {
            throw new AppearanceException(e.Message, e);
        }
        int n = m.Length;
        long mod = (p.H - 2 * Pad) / n;
        if (mod < MinModule) throw new AppearanceException("хэт жижиг (өндөр ≥ " + Num100(2 * Pad + n * MinModule) + " pt)");
        long tx = Pad + mod * n + Gap;
        long tw = p.W - tx - Pad;
        var w = new VerifyPage.Writer(reg, bld);
        List<Line>? lines = null;
        for (int f = MaxSize; f >= MinSize && lines is null && tw > 0; f--) lines = Layout(w, p, label, f, tw);
        if (lines is null) throw new AppearanceException("хэт жижиг (бичвэр багтахгүй)");
        long total = 0;
        foreach (var l in lines) total += l.Size * Leading;
        var (cm, _, _) = Rotation(p.Rotate, p.W, p.H);
        w.Op("/EIDVerify <</URL (" + p.Url + ")>> BDC");
        if (cm != "")
        {
            w.Op("q");
            w.Op(cm);
        }
        w.Op(VerifyPage.ColOk + " RG");
        w.Op("1 w");
        w.Op("0.5 0.5 " + Num100(p.W - 100) + " " + Num100(p.H - 100) + " re S");
        w.Op("q " + Num100(mod) + " 0 0 " + Num100(mod) + " " + Num100(Pad) + " " + Num100((p.H - mod * n) / 2) + " cm");
        w.Op("0 0 0 rg");
        for (int r = 0; r < n; r++)
        {
            for (int c = 0; c < n;)
            {
                if (!m[r][c])
                {
                    c++;
                    continue;
                }
                int s = c;
                while (c < n && m[r][c]) c++;
                w.Op(string.Create(CultureInfo.InvariantCulture, $"{s} {n - 1 - r} {c - s} 1 re"));
            }
        }
        w.Op("f");
        w.Op("Q");
        long cursor = p.H - Pad - (p.H - 2 * Pad - total) / 2;
        foreach (var l in lines)
        {
            cursor -= l.Size * Leading;
            w.Op(l.Color + " rg");
            w.Op(string.Create(CultureInfo.InvariantCulture,
                $"BT /F{l.Font} {l.Size} Tf {Num100(tx)} {Num100(cursor + l.Size * Descent)} Td {w.GlyphHex(l.Font, l.Text)} Tj ET"));
        }
        if (cm != "") w.Op("Q");
        w.Op("EMC");
        return Latin1.ToBytes(w.Ops.ToString());
    }

    /// <summary>
    /// Go sealContent — байгууллагын тамганы дардасны content stream (APPEARANCE_SPEC.md §6.2): иргэний дардастай ижил хүрээ,
    /// фонт, мөрийн дүрэм; QR, /EIDVerify BDC, үүрэг үгүй; бичвэр pad-аас эхэлж бүтэн өргөнийг (W − 2·pad) эзэлнэ.
    /// </summary>
    private static byte[] SealContent(AppearanceParams p, PageFont reg, PageFont bld)
    {
        if (!SealLabels.TryGetValue(p.Lang, out var label)) throw new AppearanceException("хэл " + p.Lang);
        if (p.W <= 0 || p.H <= 0 || p.W > MaxSide || p.H > MaxSide) throw new AppearanceException("хэмжээ");
        p = p with { Role = "" };
        long tw = p.W - 2 * Pad;
        var w = new VerifyPage.Writer(reg, bld);
        List<Line>? lines = null;
        for (int f = MaxSize; f >= MinSize && lines is null && tw > 0; f--) lines = Layout(w, p, label, f, tw);
        if (lines is null) throw new AppearanceException("хэт жижиг (бичвэр багтахгүй)");
        long total = 0;
        foreach (var l in lines) total += l.Size * Leading;
        var (cm, _, _) = Rotation(p.Rotate, p.W, p.H);
        if (cm != "")
        {
            w.Op("q");
            w.Op(cm);
        }
        w.Op(VerifyPage.ColOk + " RG");
        w.Op("1 w");
        w.Op("0.5 0.5 " + Num100(p.W - 100) + " " + Num100(p.H - 100) + " re S");
        long cursor = p.H - Pad - (p.H - 2 * Pad - total) / 2;
        foreach (var l in lines)
        {
            cursor -= l.Size * Leading;
            w.Op(l.Color + " rg");
            w.Op(string.Create(CultureInfo.InvariantCulture,
                $"BT /F{l.Font} {l.Size} Tf {Num100(Pad)} {Num100(cursor + l.Size * Descent)} Td {w.GlyphHex(l.Font, l.Text)} Tj ET"));
        }
        if (cm != "") w.Op("Q");
        return Latin1.ToBytes(w.Ops.ToString());
    }

    private static List<Line>? Layout(VerifyPage.Writer w, AppearanceParams p, string label, int f, long tw)
    {
        int b = f - BodyDelta;
        int limit = checked((int)(tw * 10)); // h100 → 1/1000 pt; tw ≤ 1440000
        var lines = new List<Line>();
        foreach (var t in w.WrapLimit(2, f, p.Name, limit, MaxLines)) lines.Add(new Line(2, f, VerifyPage.ColText, t));
        if (p.Role != "")
            foreach (var t in w.WrapLimit(1, b, p.Role, limit, MaxLines)) lines.Add(new Line(1, b, VerifyPage.ColText, t));
        lines.Add(new Line(1, b, VerifyPage.ColOk, label));
        lines.Add(new Line(1, b, VerifyPage.ColMuted, p.Date));
        long total = 0;
        foreach (var l in lines)
        {
            if (l.Text == "" || w.Width1000(l.Font, l.Size, l.Text) > limit) return null;
            total += l.Size * Leading;
        }
        return total > p.H - 2 * Pad ? null : lines;
    }

    /// <summary>/AP /N form XObject ба түүний 2 фонт (11 объект): ids = [form, F1 ×5, F2 ×5]. Буцаах нь объектын бие.</summary>
    public static byte[][] Objects(AppearanceParams p, uint[] ids, bool sealQr = false)
    {
        var reg = PageFont.Regular.Value;
        var bld = PageFont.Bold.Value;
        var (_, bw, bh) = Rotation(p.Rotate, p.W, p.H);
        var content = Content(p, reg, bld, sealQr);
        var o = new List<byte[]>(ids.Length)
        {
            VerifyPage.StreamObj(" /Type /XObject /Subtype /Form /BBox [0 0 " + Num100(bw) + " " + Num100(bh) + "] /Resources << /Font << /F1 " +
                                 ids[1].ToString(CultureInfo.InvariantCulture) + " 0 R /F2 " + ids[6].ToString(CultureInfo.InvariantCulture) +
                                 " 0 R >> >>", content),
        };
        o.AddRange(VerifyPage.FontBodies(ids[1..6], reg));
        o.AddRange(VerifyPage.FontBodies(ids[6..11], bld));
        return o.ToArray();
    }

    /// <summary>Харагдах гарын үсгийн талбар/widget-ийн бие (APPEARANCE_SPEC.md §2). rect — хэрэглэгчийн орон зай (h100).</summary>
    public static byte[] Widget(string fieldName, long[] rect, uint pageId, ushort pageGen, uint sigId, uint formId) =>
        Encoding.ASCII.GetBytes(string.Create(CultureInfo.InvariantCulture,
            $"<<\n  /Type /Annot\n  /Subtype /Widget\n  /Rect [{Num100(rect[0])} {Num100(rect[1])} {Num100(rect[2])} {Num100(rect[3])}]\n  /P {pageId} {pageGen} R\n  /F 4\n  /FT /Sig\n  /T ({fieldName})\n  /V {sigId} 0 R\n  /AP << /N {formId} 0 R >>\n>>"));

    /// <summary>Харагдах (x, y, w, h) → хэрэглэгчийн орон зайн /Rect (APPEARANCE_SPEC.md §1).</summary>
    public static long[] Rect(long[] box, int rot, long x, long y, long w, long h)
    {
        long bw = box[2] - box[0], bh = box[3] - box[1];
        var (vw, vh) = rot is 90 or 270 ? (bh, bw) : (bw, bh);
        if (x < 0 || y < 0 || w <= 0 || h <= 0 || x + w > vw || y + h > vh)
            throw new AppearanceException("тэгш өнцөгт хуудасны (CropBox) гадна");
        (long, long) Pt(long vx, long vy) => rot switch
        {
            90 => (box[2] - vy, box[1] + vx),
            180 => (box[2] - vx, box[3] - vy),
            270 => (box[0] + vy, box[3] - vx),
            _ => (box[0] + vx, box[1] + vy),
        };
        var (x1, y1) = Pt(x, y);
        var (x2, y2) = Pt(x + w, y + h);
        return new[] { Math.Min(x1, x2), Math.Min(y1, y2), Math.Max(x1, x2), Math.Max(y1, y2) };
    }

    /// <summary>Хуудасны (удамшсан) CropBox (байхгүй бол MediaBox) h100-аар хэвийн болгосон ба /Rotate (0–270).</summary>
    public static (long[] Box, int Rot) PageGeometry(PdfValue page)
    {
        PdfValue Inh(string key)
        {
            var v = page;
            for (int i = 0; i < MaxDepth; i++)
            {
                var x = v.Key(key);
                if (!x.IsNull) return x;
                v = v.Key("Parent");
                if (v.Kind != PdfKind.Dict) break;
            }
            return default;
        }
        var b = Inh("CropBox");
        if (b.IsNull) b = Inh("MediaBox");
        if (b.Kind != PdfKind.Array || b.Len != 4) throw new AppearanceException("хуудасны MediaBox алга");
        var f = new long[4];
        for (int i = 0; i < 4; i++)
        {
            var e = b.Index(i);
            if (e.Kind is not (PdfKind.Integer or PdfKind.Real)) throw new AppearanceException("хуудасны хайрцаг буруу");
            double v = e.Float64;
            if (!double.IsFinite(v) || Math.Abs(v) > 1e7) throw new AppearanceException("хуудасны хайрцаг буруу");
            f[i] = Round100(v);
        }
        var box = new[] { Math.Min(f[0], f[2]), Math.Min(f[1], f[3]), Math.Max(f[0], f[2]), Math.Max(f[1], f[3]) };
        int rot = 0;
        var r = Inh("Rotate");
        if (!r.IsNull)
        {
            if (r.Kind != PdfKind.Integer || r.Int64 % 90 != 0) throw new AppearanceException("хуудасны /Rotate 90-ийн үржвэр биш");
            rot = (int)((r.Int64 % 360 + 360) % 360);
        }
        return (box, rot);
    }

    /// <summary>
    /// Go core.maxPageTreeNodes (APPEARANCE_SPEC §1): the most /Pages tree nodes one walk enters, 1 + 33 × 65 537 =
    /// 2 162 722. Depth ≤ 32 alone does not bound a walk: a node listed as its own kid, a cycle between two nodes or a
    /// subtree listed many times expands to 2^32+ nodes out of a few objects. A walk stops at the page limit (65 537 pages)
    /// and a page is at depth ≤ 32, so a tree whose nodes all lead to pages has at most 33 × 65 537 nodes, whatever the fan-out.
    /// </summary>
    internal const int MaxPageTreeNodes = 1 + 33 * ((1 << 16) + 1);

    /// <summary>Nodes entered by one <see cref="WalkPages"/> call (observable by tests).</summary>
    internal sealed class PageTreeWalk
    {
        public int Visits { get; set; }
    }

    /// <summary>
    /// Go core.walkPages — calls <paramref name="page"/> for every /Type /Page node of the /Pages tree in /Kids order,
    /// depth ≤ 32 (root = 0); <paramref name="page"/> returns false to end the walk. Nodes are not deduplicated (the same
    /// /Page listed twice is two pages). Every entered node — the root and each /Kids element, whatever its type, also past
    /// the depth limit — counts; entering the node after the MaxPageTreeNodes-th → <see cref="PdfFormatException"/>
    /// (PDF_INVALID). A /Kids element that is a direct (inline) dictionary of /Type /Page or /Pages →
    /// <see cref="PdfFormatException"/> (ISO 32000-1 §7.7.3.2: kids are indirect; a direct page has no object number of its
    /// own, so the widget's page revision would overwrite the object holding it); other direct kids are skipped. Objects are
    /// read through the document's cache (each indirect object parsed once).
    /// </summary>
    internal static void WalkPages(PdfValue root, Func<PdfValue, bool> page, PageTreeWalk? w = null)
    {
        var counter = w ?? new PageTreeWalk();
        bool done = false;
        void Walk(PdfValue v, int depth, bool direct)
        {
            if (++counter.Visits > MaxPageTreeNodes)
                throw new PdfFormatException(string.Create(CultureInfo.InvariantCulture,
                    $"/Pages tree has more than {MaxPageTreeNodes} nodes (a cycle or a subtree listed too often)"));
            if (depth > MaxDepth) return;
            var t = v.Key("Type").Name;
            if (direct && t is "Page" or "Pages")
                throw new PdfFormatException("direct (inline) /" + t + " kid in /Kids — kids must be indirect references");
            if (t == "Page")
            {
                done = !page(v);
            }
            else if (t == "Pages")
            {
                var kids = v.Key("Kids");
                var raw = kids.Data as PdfArray;
                for (int i = 0; i < kids.Len && !done; i++) Walk(kids.Index(i), depth + 1, raw?[i] is not ObjPtr);
            }
        }
        Walk(root, 0, false);
    }

    /// <summary>/Pages модны n дэх (1-ээс) /Page (модны дарааллаар, гүн ≤ 32; <see cref="WalkPages"/>-ийн хязгаартай).</summary>
    public static (PdfValue Page, bool Ok) NthPage(PdfValue root, int n)
    {
        if (n < 1) return (default, false);
        PdfValue found = default;
        bool ok = false;
        WalkPages(root, p =>
        {
            if (--n == 0) (found, ok) = (p, true);
            return n > 0;
        });
        return (found, ok);
    }

    /// <summary>
    /// Go core.DefaultStampPage (PLACEMENT_SPEC.md §1a): <c>appearance.page</c> 0 үеийн хуудас — баримтын (модны
    /// дарааллаар) eID verify хуудас БИШ сүүлийн хуудас (1-ээс) ба хуудасны тоо. Verify хуудас = /Annots-д
    /// <c>/Subtype /Link</c>, <c>/A &lt;&lt; /S /URI /URI verifyUri &gt;&gt;</c> annotation-тай (байт-ижил). Бүх хуудас verify
    /// бол сүүлийнх. Хуудсыг уншиж чадахгүй бол агуулгын хуудас.
    /// </summary>
    public static (int Page, int N) DefaultStampPage(byte[] doc, string verifyUri)
    {
        var pages = PageList(Incremental.Open(doc).Root.Key("Pages"));
        int n = pages.Count;
        var scanned = new VerifyScan();
        for (int i = n - 1; i >= 0; i--)
            if (!IsVerifyPage(pages[i], verifyUri, scanned)) return (i + 1, n);
        return (n, n);
    }

    /// <summary>Go core.pageList: /Page объектууд /Pages модны дарааллаар (гүн ≤ 32, хамгийн ихдээ 65 537; <see cref="WalkPages"/>).</summary>
    internal static List<PdfValue> PageList(PdfValue root)
    {
        var pages = new List<PdfValue>();
        WalkPages(root, v =>
        {
            pages.Add(v);
            return pages.Count <= 1 << 16;
        });
        return pages;
    }

    /// <summary>
    /// Go core.SuggestVisible (PLACEMENT_SPEC.md §6, §6b): the placement SignatureRevision.Prepare would choose, without
    /// writing anything. page 0 → the last page that is not a verify page of verifyUri ("" = none skipped → the last page);
    /// x, y, w, h in h100. The rect must lie inside the page (AppearanceException otherwise), exactly as for Prepare.
    /// Pages — the visible size (h100) of every page; null = that page's geometry is unreadable.
    /// </summary>
    public static (int Page, PlaceResult Placement, (long W, long H)?[] Pages) Suggest(byte[] doc, string verifyUri, int page, long x, long y,
        long w, long h, bool exact)
    {
        var pages = PageList(Incremental.Open(doc).Root.Key("Pages"));
        int n = pages.Count;
        if (page == 0)
        {
            page = n;
            var scanned = new VerifyScan();
            for (int i = n - 1; verifyUri != "" && i >= 0; i--)
            {
                if (!IsVerifyPage(pages[i], verifyUri, scanned))
                {
                    page = i + 1;
                    break;
                }
            }
        }
        if (page < 1 || page > n)
            throw new AppearanceException(string.Create(CultureInfo.InvariantCulture, $"page {page} > хуудасны тоо {n}"));
        var sizes = new (long W, long H)?[n];
        for (int i = 0; i < n; i++)
        {
            try
            {
                var (b, r) = PageGeometry(pages[i]);
                long vw = b[2] - b[0], vh = b[3] - b[1];
                sizes[i] = r is 90 or 270 ? (vh, vw) : (vw, vh);
            }
            catch (AppearanceException)
            {
            }
        }
        var (box, rot) = PageGeometry(pages[page - 1]);
        Rect(box, rot, x, y, w, h);
        return (page, StampPlacement.Choose(pages[page - 1], box, rot, x, y, w, h, exact), sizes);
    }

    /// <summary>Go isVerifyPage-ийн уншиx /Annots-ийн дээд тоо (PLACEMENT_SPEC §3.7-тэй ижил).</summary>
    internal const int MaxVerifyAnnots = 10000;

    /// <summary>
    /// Go core.maxVerifyScanAnnots: the most /Annots entries one verify-page scan reads over all pages (each page at most
    /// MaxVerifyAnnots); one more → <see cref="PdfFormatException"/> (PDF_INVALID).
    /// </summary>
    internal const int MaxVerifyScanAnnots = 1 << 17;

    /// <summary>/Annots entries read by one verify-page scan.</summary>
    internal sealed class VerifyScan
    {
        public int Annots;
    }

    /// <summary>
    /// Go isVerifyPage: хуудсын /Annots-д verifyUri руу заасан Link байгаа эсэх. Уншиж чадахгүй → false. Entries are counted
    /// in <paramref name="scanned"/> before each is read; past MaxVerifyScanAnnots → <see cref="PdfFormatException"/> (not
    /// swallowed).
    /// </summary>
    internal static bool IsVerifyPage(PdfValue page, string verifyUri, VerifyScan scanned)
    {
        PdfValue annots;
        try
        {
            annots = page.Key("Annots");
        }
        catch (Exception e) when (Prechecks.IsParseError(e))
        {
            return false;
        }
        if (annots.Kind != PdfKind.Array) return false;
        int m = Math.Min(annots.Len, MaxVerifyAnnots);
        for (int i = 0; i < m; i++)
        {
            if (++scanned.Annots > MaxVerifyScanAnnots)
                throw new PdfFormatException(string.Create(CultureInfo.InvariantCulture,
                    $"verify page scan reads more than {MaxVerifyScanAnnots} annotations"));
            try
            {
                var a = annots.Index(i);
                if (a.Kind != PdfKind.Dict || a.Key("Subtype").Name != "Link") continue;
                var act = a.Key("A");
                if (act.Kind == PdfKind.Dict && act.Key("S").Name == "URI" && act.Key("URI").Kind == PdfKind.String &&
                    string.Equals(act.Key("URI").RawString, verifyUri, StringComparison.Ordinal))
                    return true;
            }
            catch (Exception e) when (Prechecks.IsParseError(e))
            {
                return false;
            }
        }
        return false;
    }

    /// <summary>Баримтын /Pages модны /Page объектын тоо (модыг тоолно, /Count-д итгэхгүй; <see cref="WalkPages"/>).</summary>
    public static int PageCount(byte[] doc)
    {
        var inc = Incremental.Open(doc);
        int n = 0;
        WalkPages(inc.Root.Key("Pages"), _ =>
        {
            n++;
            return n <= 1 << 16;
        });
        return n;
    }
}
