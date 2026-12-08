using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using GeregeSystems.EidMongolia.Pades.Pdf;
using GeregeSystems.EidMongolia.Pades.Validation;
using Xunit;

namespace GeregeSystems.EidMongolia.Pades.Tests;

/// <summary>
/// Hybrid-reference PDF (classic trailer + /XRefStm, ISO 32000-1 §7.5.8.4) — ca-eidmongolia-mn docs/specs/hybrid-xref.md, Go reference
/// server/internal/validate/hybrid_xref_test.go. Fixture-ууд testdata/hybrid-xref/ (байт-ижил хуулбар; README.md-д хүлээгдэх дүн).
/// </summary>
public class HybridXrefTests
{
    private const int HybridBaseEnd = 1256; // 01-hybrid-base.pdf-ийн урт = 02-ийн гарын үсгийн revision-ий суурь
    private const int HybridSignedEnd = 2140; // 02-hybrid-signed-mobile.pdf-ийн урт = ByteRange-ийн төгсгөл

    private static byte[] Fixture(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "testdata", "hybrid-xref", name));

    private static PdfView Open(byte[] b) => PdfView.Open(b, b.Length, new PdfBudget());

    /// <summary>Go knownSignatures: эцсийн харагдацын /ByteRange, /Contents бүхий (/Type /Sig эсвэл /Type-гүй) объектууд.</summary>
    private static Dictionary<int, long[]> Known(byte[] doc)
    {
        var known = new Dictionary<int, long[]>();
        PdfView v;
        try
        {
            v = Open(doc);
        }
        catch (Exception)
        {
            return known;
        }
        foreach (var kv in v.Xref)
        {
            if (!P.InUse(kv.Value)) continue;
            object? o;
            try
            {
                o = v.Get(kv.Key);
            }
            catch (Exception)
            {
                continue;
            }
            if (o is not Dictionary<string, object?> d || P.Get(d, "Contents") is null || P.Get(d, "ByteRange") is not List<object?> br) continue;
            var t = P.Get(d, "Type");
            if (t is not null && !P.IfaceEq(t, new PName("Sig"))) continue;
            var r = new long[br.Count];
            for (int i = 0; i < br.Count; i++) r[i] = br[i] is long x ? x : 0;
            known[kv.Key] = r;
        }
        return known;
    }

    /// <summary>Go testRevisions(doc).later(end): өргөн профайлын дүн; own (prod) зөвшөөрсөн бол өргөн ч ижлээр зөвшөөрнө.</summary>
    private static LaterChanges Later(byte[] doc, long end)
    {
        var known = Known(doc);
        var broad = new Revisions(doc, known, ownProfile: false).Later(end);
        var own = new Revisions(doc, known, ownProfile: true).Later(end);
        if (own.SignaturesOnly)
        {
            Assert.True(broad.SignaturesOnly);
            Assert.Equal(broad.Signatures, own.Signatures);
            Assert.False(own.Visible);
        }
        return broad;
    }

    // ── Validator (PdfView, Revisions) — README-ийн хүснэгт ──

    [Theory]
    [InlineData("01-hybrid-base.pdf")]
    [InlineData("02-hybrid-signed-mobile.pdf")]
    [InlineData("04-hybrid-same-entry.pdf")]
    [InlineData("07-hybrid-later-modifies.pdf")]
    public void Opens(string name)
    {
        var v = Open(Fixture(name));
        // 5 нь зөвхөн /XRefStm-д (ObjStm 6 дотор); хуучин хүснэгт 5-ыг free гэдэг — шинэ хэсэг ялна.
        var e = P.Ent(v.Xref, 5);
        Assert.Equal(P.EntComp, e.Kind);
        Assert.Equal(6L, e.Off);
        var d = Assert.IsType<Dictionary<string, object?>>(v.Deref(new PRef(5, 0)));
        Assert.Equal(new PName("Helvetica"), P.Get(d, "BaseFont"));
    }

    [Fact]
    public void OpensPlainControl() => Assert.NotNull(Open(Fixture("24-plain-valid.pdf")));

    public static IEnumerable<object[]> Rejected() => new[]
    {
        "03-hybrid-conflict.pdf", "05-hybrid-xrefstm-out-of-range.pdf", "06-hybrid-xrefstm-not-xref.pdf",
        "08-hybrid-later-xrefstm-into-signed.pdf", "09-hybrid-stream-free-hides-older.pdf", "10-hybrid-stm-beyond-size.pdf",
        "11-hybrid-stm-prev.pdf", "12-hybrid-stm-root.pdf", "13-hybrid-xrefstm-alias.pdf", "14-hybrid-stm-container-beyond-size.pdf",
        "15-hybrid-stm-gen-overflow.pdf", "16-hybrid-stm-duplicate-row.pdf", "17-hybrid-table-duplicate-row.pdf",
        "18-plain-inuse-beyond-size.pdf", "19-hybrid-same-section-free.pdf", "20-hybrid-stm-size-above-trailer.pdf",
        "21-plain-encrypt-older-section.pdf", "22-plain-startxref-outside-1024.pdf", "23-plain-junk-after-eof.pdf",
        "25-plain-obj0-in-use.pdf", "26-hybrid-stm-obj0-type1.pdf", "27-plain-subsection-1-free.pdf",
        "29-hybrid-stm-indirect-length.pdf", "30-plain-size-real.pdf", "31-hybrid-stm-predictor-colors2-bpc16.pdf",
    }.Select(n => new object[] { n });

    [Theory]
    [MemberData(nameof(Rejected))]
    public void RejectsSyntax(string name)
    {
        var ex = Assert.Throws<PdfObjException>(() => Open(Fixture(name)));
        Assert.Equal(PdfObjException.Syntax().Message, ex.Message);
    }

    /// <summary>R8: ObjStm-ийн агуулагч үе 0 байх ёстой — 28 нээгдэнэ, харин 5-ыг уншихад алдаа.</summary>
    [Fact]
    public void ObjStmContainerGeneration()
    {
        var v = Open(Fixture("28-hybrid-objstm-gen1.pdf"));
        Assert.Throws<PdfObjException>(() => v.Deref(new PRef(5, 0)));
    }

    /// <summary>Mobile signer (PdfIncremental.finish) Word-ийн hybrid суурин дээр classic хүснэгт + /Prev бичнэ (R6): хоёр профайлд зөвхөн гарын үсэг.</summary>
    [Fact]
    public void MobileSignatureIsSignaturesOnly()
    {
        var doc = Fixture("02-hybrid-signed-mobile.pdf");
        Assert.Equal(HybridSignedEnd, doc.Length);
        Assert.Equal(HybridBaseEnd, Fixture("01-hybrid-base.pdf").Length);
        var got = Later(doc, HybridBaseEnd);
        Assert.True(got.SignaturesOnly);
        Assert.Equal(1, got.Signatures);
        var own = new Revisions(doc, Known(doc), ownProfile: true).Later(HybridBaseEnd);
        Assert.True(own.SignaturesOnly);
        Assert.Equal(1, own.Signatures);
    }

    /// <summary>R5: гарын үсгийн дараах hybrid хэсэг аль ч профайлд өөрчлөлт (07 — stream-ээр 4-ийг солино, 08 — хуучин stream руу).</summary>
    [Theory]
    [InlineData("07-hybrid-later-modifies.pdf")]
    [InlineData("08-hybrid-later-xrefstm-into-signed.pdf")]
    public void LaterSectionIsModification(string name)
    {
        var doc = Fixture(name);
        Assert.Equal(LaterChanges.Nothing, Later(doc, HybridSignedEnd));
        Assert.Equal(LaterChanges.Nothing, new Revisions(doc, Known(doc), ownProfile: true).Later(HybridSignedEnd));
    }

    // ── Signer-ийн уншигч (PdfDocument; Incremental.Open = Prepare/Seal/DSS) — README: 01, 02, 04, 07, 24 (ба 21, шифрлэлттэй тул
    // signer татгалзана) нээгдэнэ, бусдыг татгалзана ──

    [Theory]
    [InlineData("01-hybrid-base.pdf")]
    [InlineData("02-hybrid-signed-mobile.pdf")]
    [InlineData("04-hybrid-same-entry.pdf")]
    [InlineData("07-hybrid-later-modifies.pdf")]
    public void ReaderOpens(string name)
    {
        var b = Fixture(name);
        var doc = PdfDocument.Open(b);
        Assert.Equal("table", doc.XrefType);
        var font = doc.Resolve(default, new ObjPtr(5, 0));
        Assert.Equal(PdfKind.Dict, font.Kind);
        Assert.Equal("Helvetica", font.Key("BaseFont").Name);
        Assert.Equal(PdfKind.Dict, doc.Trailer.Key("Root").Kind);
        Assert.NotNull(Incremental.Open(b));
    }

    [Fact]
    public void ReaderOpensPlainControl() => Assert.NotNull(Incremental.Open(Fixture("24-plain-valid.pdf")));

    [Theory]
    [MemberData(nameof(Rejected))]
    public void SignerRefuses(string name)
    {
        var b = Fixture(name);
        Assert.ThrowsAny<PdfFormatException>(() => Incremental.Open(b));
        var ex = Assert.Throws<EidPadesException>(() => EidPades.Prepare(b, PrepOpts()));
        Assert.Contains(ex.RawCode, new[] { "PDF_INVALID", "PDF_ENCRYPTED" });
    }

    /// <summary>28: уншигч ч ObjStm-ийг «6 0 R»-ээр татдаг тул үе 1-тэй агуулагчаас 5 уншигдахгүй (validator-тай ижил).</summary>
    [Fact]
    public void ReaderObjStmContainerGeneration()
    {
        var doc = PdfDocument.Open(Fixture("28-hybrid-objstm-gen1.pdf"));
        Assert.ThrowsAny<PdfFormatException>(() => doc.Resolve(default, new ObjPtr(5, 0)));
    }

    private static PrepareOptions PrepOpts()
    {
        byte[] Pem(string n) => X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(Fixtures.Golden, "pki", n))).RawData;
        return new PrepareOptions { SignerCert = Pem("citizen.pem"), Chain = new[] { Pem("04.pem"), Pem("03.pem"), Pem("02.pem") } };
    }

    /// <summary>
    /// Word-ийн hybrid суурин дээрх манай гарын үсгийн revision (R6): classic хүснэгт + /Prev (hybrid хэсгийн байрлал), /XRefStm-гүй,
    /// stream/ObjStm-ийн объектуудыг дахин бичихгүй — 02-ийн хэлбэр; validator (өргөн ба own профайл) зөвхөн гарын үсэг гэж ангилна.
    /// </summary>
    [Fact]
    public void PrepareOnHybridWritesClassicRevision()
    {
        var input = Fixture("01-hybrid-base.pdf");
        Assert.NotEmpty(EidPades.Prepare(input, PrepOpts()).Dtbs); // Prechecks + бүтэн Prepare hybrid оролтыг хүлээн авна
        var pdf = SignatureRevision.Prepare(input, new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.FromHours(8)), "TEST", "").Pdf;
        Assert.True(pdf.AsSpan(0, input.Length).SequenceEqual(input));
        var head = Encoding.Latin1.GetString(input);
        var startxref = head.Substring(head.LastIndexOf("startxref", StringComparison.Ordinal) + 9).Trim().Split('\r', '\n')[0];
        var tail = Encoding.Latin1.GetString(pdf, input.Length, pdf.Length - input.Length);
        Assert.Contains("\nxref\n", tail, StringComparison.Ordinal);
        Assert.Contains("/Prev " + startxref + " >>", tail, StringComparison.Ordinal);
        Assert.DoesNotContain("XRefStm", tail, StringComparison.Ordinal);
        Assert.DoesNotContain("/Type /XRef", tail, StringComparison.Ordinal);
        foreach (var n in new[] { 5, 6, 7, 8 }) Assert.DoesNotContain("\n" + n + " 0 obj", tail, StringComparison.Ordinal);
        var got = Later(pdf, input.Length);
        Assert.True(got.SignaturesOnly);
        Assert.Equal(1, got.Signatures);
        var known = Known(pdf);
        Assert.Single(known);
        Assert.True(new Revisions(pdf, known, ownProfile: true).Later(input.Length).SignaturesOnly);
    }

    /// <summary>Extract (ValidatePdf-ийн уншигч) 02-ийн гарын үсгийг (10 0 obj, ByteRange [0 1399 1465 675]) олно.</summary>
    [Fact]
    public void ExtractFindsMobileSignature()
    {
        var (sigs, _) = Extract.Run(Fixture("02-hybrid-signed-mobile.pdf"), CancellationToken.None);
        var sig = Assert.Single(sigs);
        Assert.Equal(10, sig.ObjNum);
        Assert.Equal(new long[] { 0, 1399, 1465, 675 }, sig.ByteRange);
        Assert.True(sig.CoversWhole);
    }
}
