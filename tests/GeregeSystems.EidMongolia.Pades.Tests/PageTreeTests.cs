using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using GeregeSystems.EidMongolia.Pades.Pdf;
using Xunit;

namespace GeregeSystems.EidMongolia.Pades.Tests;

/// <summary>
/// PDF reader hardening (Go eid-mongolia-sdk-go PRs 80/81; Swift/Kotlin ParserHardening): /Pages tree walk bound
/// (APPEARANCE_SPEC §1, 1 + 33 × 65 537 nodes), inline page-tree kids, the verify-page scan bound (PLACEMENT_SPEC §1a),
/// object-stream header ids (PRECHECKS #2b), a newer free xref-stream entry hiding an older one, and the occupancy scan
/// inflating a repeated stream once. Same inputs as Go pagetree_test.go / objstm_ids_test.go and the native tests.
/// </summary>
public class PageTreeTests
{
    private const string Letter = "/MediaBox [0 0 612 792]";

    private static readonly DateTimeOffset Now = new(2026, 12, 1, 20, 0, 0, TimeSpan.FromHours(8));

    private static readonly Visible Vis = new(1, 1000, 1000, 22000, 6400, "A B", "", "mn", "2026-12-01 20:00 (+08)", "");

    private static byte[] L(string s) => Encoding.Latin1.GetBytes(s);

    /// <summary>Go pageTreePDF — Catalog (1) + the given objects from 2 on (2 = the /Pages root).</summary>
    private static byte[] PageTree(params string[] objs) =>
        PlacementTests.Pdf(new object[] { "<< /Type /Catalog /Pages 2 0 R >>" }.Concat(objs).ToArray());

    /// <summary>Go chainPDF — /Pages nodes 2…levels+1, node k listing node k+1 twice; the last lists leaf twice.</summary>
    private static byte[] Chain(int levels, string leaf)
    {
        var objs = new List<string>();
        for (int k = 2; k <= levels + 1; k++) objs.Add($"<< /Type /Pages /Kids [{k + 1} 0 R {k + 1} 0 R] /Count 2 >>");
        objs.Add(leaf);
        return PageTree(objs.ToArray());
    }

    private static string Refs(int id, int n) => string.Join(" ", Enumerable.Repeat($"{id} 0 R", n));

    private static PdfValue PagesRoot(byte[] doc) => Incremental.Open(doc).Root.Key("Pages");

    private static readonly byte[] SelfKid = PageTree("<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>");

    /// <summary>The walk bound's error: a PdfFormatException (PDF_INVALID), not an AppearanceException (REQUEST_INVALID).</summary>
    private static void TreeBound(Action f)
    {
        var e = Assert.Throws<PdfFormatException>(f);
        Assert.Contains("/Pages tree has more than 2162722 nodes", e.Message, StringComparison.Ordinal);
    }

    private static void Inline(Action f)
    {
        var e = Assert.Throws<PdfFormatException>(f);
        Assert.Contains("inline", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void WalkBoundedSelfKidCycleWideDag()
    {
        Assert.Equal(1 + 33 * 65_537, SignatureAppearance.MaxPageTreeNodes);
        var cycle = PageTree("<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>", "<< /Type /Pages /Kids [2 0 R 2 0 R] /Count 2 >>");
        // 40 levels × 2 = 2^40 paths to an empty /Pages node, no page anywhere: no page limit ends it.
        var wideDag = Chain(40, "<< /Type /Pages /Kids [] /Count 0 >>");
        foreach (var doc in new[] { SelfKid, cycle, wideDag })
        {
            TreeBound(() => SignatureAppearance.PageCount(doc));
            var w = new SignatureAppearance.PageTreeWalk();
            TreeBound(() => SignatureAppearance.WalkPages(PagesRoot(doc), _ => true, w));
            Assert.Equal(SignatureAppearance.MaxPageTreeNodes + 1, w.Visits);
        }
    }

    [Fact]
    public void EveryWalkerSharesTheBound()
    {
        TreeBound(() => SignatureAppearance.DefaultStampPage(SelfKid, ""));
        TreeBound(() => SignatureAppearance.Suggest(SelfKid, "", 1, 1000, 1000, 10000, 5000, false));
        TreeBound(() => SignatureAppearance.NthPage(PagesRoot(SelfKid), 1));
        TreeBound(() => SignatureRevision.Prepare(SelfKid, Now, "A B", ""));
        TreeBound(() => SignatureRevision.Prepare(SelfKid, Now, "A B", "", Vis));
        var e = Assert.Throws<EidPadesException>(() => EidPades.SuggestPlacement(SelfKid, new Appearance { X = 10, Y = 10, Width = 220, Height = 64 }));
        Assert.Equal("PDF_INVALID", e.RawCode);
    }

    [Fact]
    public void TreesWithinTheBoundUnchanged()
    {
        var page = $"<< /Type /Page /Parent 2 0 R {Letter} >>";
        // The same /Page listed twice is two pages (counted twice, not deduplicated).
        Assert.Equal(2, SignatureAppearance.PageCount(PageTree("<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>", page)));
        // A cycle that does not branch stops at depth 32: the page is counted once per depth 1…32.
        Assert.Equal(32, SignatureAppearance.PageCount(PageTree("<< /Type /Pages /Kids [3 0 R 2 0 R] /Count 2 >>", page)));
        // 2^17 listings of one page: the walk stops at the page limit (65 537) inside the bound.
        Assert.Equal((1 << 16) + 1, SignatureAppearance.PageCount(Chain(17, page)));
        // /Kids given as an indirect reference to an array.
        Assert.Equal(1, SignatureAppearance.PageCount(PageTree("<< /Type /Pages /Kids 4 0 R /Count 1 >>", page, "[3 0 R]")));
    }

    [Fact]
    public void ExactNodeBoundary()
    {
        // Root → 33 × node 3 → 65 536 × empty node 4: 1 + 33 + 33 × 65 536 = MaxPageTreeNodes.
        var mid = $"<< /Type /Pages /Kids [{Refs(4, 1 << 16)}] >>";
        const string empty = "<< /Type /Pages /Kids [] >>";
        var exact = PageTree($"<< /Type /Pages /Kids [{Refs(3, 33)}] >>", mid, empty);
        var w = new SignatureAppearance.PageTreeWalk();
        SignatureAppearance.WalkPages(PagesRoot(exact), _ => true, w);
        Assert.Equal(SignatureAppearance.MaxPageTreeNodes, w.Visits);
        Assert.Equal(0, SignatureAppearance.PageCount(exact));
        TreeBound(() => SignatureAppearance.PageCount(PageTree($"<< /Type /Pages /Kids [{Refs(3, 33)} 4 0 R] >>", mid, empty)));
    }

    [Fact]
    public void VerifyScanBound()
    {
        const string uri = "https://ca.eidmongolia.mn/verify/8c9d0e1f-2a3b-4c4d-8e5f-6a7b8c9d0e1f";
        static byte[] Doc(int firstAnnots)
        {
            // 2 Pages, 3 page 1, 4…16 pages 2…14, 17 = 10 000 entries, 18 = page 1's entries, 19 text, 20 link.
            var objs = new List<string> { "<< /Type /Pages /Kids [" + string.Join(" ", Enumerable.Range(3, 14).Select(i => $"{i} 0 R")) + "] /Count 14 >>" };
            objs.Add($"<< /Type /Page /Parent 2 0 R {Letter} /Annots 18 0 R >>");
            for (int i = 4; i <= 16; i++) objs.Add($"<< /Type /Page /Parent 2 0 R {Letter} /Annots 17 0 R >>");
            objs.Add($"[{Refs(19, SignatureAppearance.MaxVerifyAnnots - 1)} 20 0 R]");
            objs.Add($"[{Refs(19, firstAnnots - 1)} 20 0 R]");
            objs.Add("<< /Type /Annot /Subtype /Text >>");
            objs.Add($"<< /Type /Annot /Subtype /Link /A << /S /URI /URI ({uri}) >> >>");
            return PageTree(objs.ToArray());
        }
        int first = SignatureAppearance.MaxVerifyScanAnnots - 13 * SignatureAppearance.MaxVerifyAnnots;
        Assert.Equal((14, 14), SignatureAppearance.DefaultStampPage(Doc(first), uri));
        var e = Assert.Throws<PdfFormatException>(() => SignatureAppearance.DefaultStampPage(Doc(first + 1), uri));
        Assert.Contains("annotations", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void InlineKidsRejected()
    {
        var cases = new[]
        {
            PageTree("<< /Type /Pages /Kids [<< /Type /Pages /Kids [3 0 R] >>] /Count 1 >>", $"<< /Type /Page /Parent 2 0 R {Letter} >>"),
            PageTree($"<< /Type /Pages /Kids [<< /Type /Page {Letter} >> 3 0 R] /Count 2 >>", $"<< /Type /Page /Parent 2 0 R {Letter} >>"),
        };
        foreach (var doc in cases)
        {
            Inline(() => SignatureAppearance.PageCount(doc));
            Inline(() => SignatureAppearance.DefaultStampPage(doc, ""));
            Inline(() => SignatureAppearance.Suggest(doc, "", 1, 1000, 1000, 10000, 5000, false));
            Inline(() => SignatureAppearance.NthPage(PagesRoot(doc), 1));
            Inline(() => SignatureRevision.Prepare(doc, Now, "A B", ""));
            Inline(() => SignatureRevision.Prepare(doc, Now, "A B", "", Vis));
        }
        var other = PageTree("<< /Type /Pages /Kids [null 7 << /Foo 1 >> 3 0 R] /Count 1 >>", $"<< /Type /Page /Parent 2 0 R {Letter} >>");
        Assert.Equal(1, SignatureAppearance.PageCount(other));
        // The root is never a /Kids element: a direct root is walked.
        Assert.Equal(1, SignatureAppearance.PageCount(PlacementTests.Pdf("<< /Type /Catalog /Pages << /Type /Pages /Kids [2 0 R] /Count 1 >> >>",
            $"<< /Type /Page {Letter} >>")));
    }

    /// <summary>
    /// Go objStmIDsPDF: obj 1 Catalog, obj 4 an unfiltered ObjStm (/N n, data = header + bodies, /First = header length),
    /// obj 2 the xref stream (objects 0…5); members maps an object number (3 or 5) to its index in ObjStm 4.
    /// </summary>
    private static byte[] ObjStmIdsPdf(int n, string header, Dictionary<int, int> members)
    {
        var ms = new MemoryStream();
        void W(string s) => ms.Write(L(s));
        W("%PDF-1.5\n%" + new string('x', 300) + "\n");
        int off1 = (int)ms.Length;
        W("1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        int off4 = (int)ms.Length;
        var data = header + "<<>> <<>>";
        W($"4 0 obj\n<< /Type /ObjStm /N {n} /First {header.Length} /Length {data.Length} >>\nstream\n{data}\nendstream\nendobj\n");
        int off2 = (int)ms.Length;
        static byte[] Row(int t, int f2, int f3) => new[] { (byte)t, (byte)(f2 >> 8), (byte)f2, (byte)f3 };
        var rows = new List<byte[]> { Row(0, 0, 0xff), Row(1, off1, 0), Row(1, off2, 0), Row(0, 0, 0), Row(1, off4, 0), Row(0, 0, 0) };
        foreach (var (num, idx) in members) rows[num] = Row(2, 4, idx);
        W("2 0 obj\n<< /Type /XRef /Size 6 /W [1 2 1] /Index [0 6] /Root 1 0 R /Length 24 >>\nstream\n");
        foreach (var r in rows) ms.Write(r);
        W($"\nendstream\nendobj\nstartxref\n{off2}\n%%EOF\n");
        return ms.ToArray();
    }

    /// <summary>"3:0 5:1" → {3: 0, 5: 1} (object number → index in ObjStm 4).</summary>
    private static Dictionary<int, int> Members(string m) =>
        m.Split(' ').Select(x => x.Split(':')).ToDictionary(x => int.Parse(x[0], CultureInfo.InvariantCulture), x => int.Parse(x[1], CultureInfo.InvariantCulture));

    /// <summary>Go TestCheckStructureObjStmIDs: a header that makes the first-id-match reader and the index readers read different objects fails.</summary>
    [Theory]
    [InlineData("consistent", 2, "3 0 5 5 ", "3:0 5:1", false)]
    [InlineData("non-integer id (reads as 0) not referenced", 2, "[ 0 5 5 ", "5:1", false)]
    [InlineData("string, hex string and name tokens read as 0", 3, "(a) <0A> /N 0 5 5 ", "5:2", false)]
    [InlineData("malformed hex string ends the header", 2, "<0G> 0 5 5 ", "5:1", true)]
    [InlineData("/N 1: only the first pair is read", 1, "3 0 3 5 ", "3:0", false)]
    [InlineData("duplicate id", 2, "3 0 3 5 ", "3:1", true)]
    [InlineData("duplicate id after the member", 3, "3 0 5 5 3 0 ", "3:0 5:1", true)]
    [InlineData("id disagrees with the xref index", 2, "5 0 3 5 ", "3:0 5:1", true)]
    [InlineData("id 2^32 + 3 (uint32 → 3)", 2, "4294967299 0 5 5 ", "3:0 5:1", true)]
    [InlineData("id ≥ 2^21", 2, "2097152 0 5 5 ", "5:1", true)]
    [InlineData("negative id", 2, "-3 0 5 5 ", "5:1", true)]
    [InlineData("id beyond int64", 2, "99999999999999999999 0 5 5 ", "5:1", true)]
    [InlineData("xref index beyond the header", 1, "3 0 5 5 ", "3:0 5:1", true)]
    [InlineData("xref index beyond /N", 1, "3 0 ", "3:0 5:1", true)]
    [InlineData("pair ended by a token the library rejects", 2, "3 0 5 ) ", "3:0 5:1", true)]
    public void ObjStmHeaderIds(string name, int n, string header, string members, bool bad)
    {
        var doc = ObjStmIdsPdf(n, header, Members(members));
        if (bad) Assert.Throws<PdfStructureException>(() => Structure.Check(doc));
        else Structure.Check(doc);
        Assert.NotEmpty(name); // the case name is shown by xunit
    }

    [Fact]
    public void ObjStmHeaderIdsPublicApi()
    {
        var e = Assert.Throws<EidPadesException>(() => EidPades.SuggestPlacement(ObjStmIdsPdf(2, "5 0 3 5 ", Members("3:0 5:1")),
            new Appearance { X = 10, Y = 10, Width = 220, Height = 64 }));
        Assert.Equal("PDF_INVALID", e.RawCode);
        Assert.IsType<PdfStructureException>(e.InnerException);
    }

    /// <summary>Two xref streams: the older (6) registers object 5 = (old); the newer (7, /Prev → 6) has one row (type, f2) for 5.</summary>
    private static byte[] XrefStreamsDoc(int type, int f2)
    {
        static byte[] Row(int t, int o, int g) => new[] { (byte)t, (byte)(o >> 8), (byte)o, (byte)g };
        var ms = new MemoryStream();
        void W(string s) => ms.Write(L(s));
        W("%PDF-1.5\n");
        int o1 = (int)ms.Length;
        W("1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        int o5 = (int)ms.Length;
        W("5 0 obj\n(old)\nendobj\n");
        int oA = (int)ms.Length;
        var rowsA = new[] { Row(0, 0, 255), Row(1, o1, 0), Row(0, 0, 0), Row(0, 0, 0), Row(0, 0, 0), Row(1, o5, 0), Row(1, oA, 0) };
        W($"6 0 obj\n<< /Type /XRef /Size 7 /W [1 2 1] /Index [0 7] /Root 1 0 R /Length {rowsA.Length * 4} >>\nstream\n");
        foreach (var r in rowsA) ms.Write(r);
        W("\nendstream\nendobj\n");
        int oB = (int)ms.Length;
        W($"7 0 obj\n<< /Type /XRef /Size 8 /W [1 2 1] /Index [5 1 7 1] /Root 1 0 R /Prev {oA} /Length 8 >>\nstream\n");
        ms.Write(Row(type, f2, 0));
        ms.Write(Row(1, oB, 0));
        W($"\nendstream\nendobj\nstartxref\n{oB}\n%%EOF\n");
        return ms.ToArray();
    }

    [Fact]
    public void NewerFreeXrefStreamEntryHidesOlder()
    {
        static PdfValue Object5(byte[] doc) => PdfDocument.Open(doc).Resolve(default, new ObjPtr(5, 0));
        Assert.True(Object5(XrefStreamsDoc(0, 0)).IsNull, "type 0 (free)");
        Assert.True(Object5(XrefStreamsDoc(1, 0)).IsNull, "type 1 at offset 0");
        Assert.Equal("old", Object5(XrefStreamsDoc(3, 0)).RawString); // unknown type: the older entry stays
    }

    [Fact]
    public void ClassicFreeEntryDoesNotHideOlder()
    {
        var sb = new StringBuilder("%PDF-1.4\n");
        int o1 = sb.Length;
        sb.Append("1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        int o2 = sb.Length;
        sb.Append("2 0 obj\n(old)\nendobj\n");
        int xa = sb.Length;
        sb.Append($"xref\n0 3\n0000000000 65535 f \n{o1:D10} 00000 n \n{o2:D10} 00000 n \ntrailer\n<< /Size 3 /Root 1 0 R >>\n");
        int xb = sb.Length;
        sb.Append($"xref\n2 1\n0000000000 00001 f \ntrailer\n<< /Size 3 /Root 1 0 R /Prev {xa} >>\nstartxref\n{xb}\n%%EOF\n");
        Assert.Equal("old", PdfDocument.Open(L(sb.ToString())).Resolve(default, new ObjPtr(2, 0)).RawString);
    }

    /// <summary>A stream listed 100 000 times in /Contents is inflated once per scan (1 MB of input, 0 bytes of output).</summary>
    [Fact]
    public void RepeatedContentStreamInflatedOnce()
    {
        // zlib: 200 000 empty stored blocks + a final empty one, adler32(empty) = 1. Without the cache: ≈ 100 GB of inflate input.
        const int blocks = 200_000;
        var z = new byte[2 + 5 * (blocks + 1) + 4];
        z[0] = 0x78;
        z[1] = 0x01;
        for (int i = 0; i <= blocks; i++)
        {
            int at = 2 + 5 * i;
            z[at] = (byte)(i == blocks ? 1 : 0);
            z[at + 3] = 0xff;
            z[at + 4] = 0xff;
        }
        z[^1] = 1;
        var doc = PlacementTests.Pdf("<< /Type /Catalog /Pages 2 0 R >>", "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            $"<< /Type /Page /Parent 2 0 R {Letter} /Contents [{Refs(4, 100_000)}] >>", PlacementTests.Stream("/Filter /FlateDecode", z));
        var (page, ok) = SignatureAppearance.NthPage(PagesRoot(doc), 1);
        Assert.True(ok);
        var boxes = Occupancy.Scan(page, new long[] { 0, 0, 61200, 79200 });
        Assert.NotNull(boxes);
        Assert.Empty(boxes);
    }
}
