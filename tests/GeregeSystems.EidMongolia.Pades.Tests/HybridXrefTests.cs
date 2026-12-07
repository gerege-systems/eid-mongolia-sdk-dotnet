using System;
using System.Collections.Generic;
using System.IO;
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
    private const int HybridBaseEnd = 805; // 01-hybrid-base.pdf-ийн урт = 02-ийн гарын үсгийн revision-ий суурь
    private const int HybridSignedEnd = 1594; // 02-hybrid-signed-mobile.pdf-ийн урт = ByteRange-ийн төгсгөл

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

    [Theory]
    [InlineData("01-hybrid-base.pdf")]
    [InlineData("02-hybrid-signed-mobile.pdf")]
    [InlineData("04-hybrid-same-entry.pdf")]
    [InlineData("07-hybrid-later-modifies.pdf")]
    public void Opens(string name)
    {
        var v = Open(Fixture(name));
        // 5 нь зөвхөн /XRefStm-д (ObjStm 6 дотор): хүснэгтийн free мөрийг stream-ийнх орлоно.
        var e = P.Ent(v.Xref, 5);
        Assert.Equal(P.EntComp, e.Kind);
        Assert.Equal(6L, e.Off);
        var o = v.Deref(new PRef(5, 0));
        var d = Assert.IsType<Dictionary<string, object?>>(o);
        Assert.Equal(new PName("Helvetica"), P.Get(d, "BaseFont"));
    }

    [Theory]
    [InlineData("03-hybrid-conflict.pdf")]
    [InlineData("05-hybrid-xrefstm-out-of-range.pdf")]
    [InlineData("06-hybrid-xrefstm-not-xref.pdf")]
    [InlineData("08-hybrid-later-xrefstm-into-signed.pdf")]
    [InlineData("09-hybrid-stream-free-hides-older.pdf")]
    [InlineData("10-hybrid-stm-beyond-size.pdf")]
    [InlineData("11-hybrid-stm-prev.pdf")]
    [InlineData("12-hybrid-stm-root.pdf")]
    [InlineData("13-hybrid-xrefstm-alias.pdf")]
    [InlineData("14-hybrid-stm-container-beyond-size.pdf")]
    [InlineData("15-hybrid-stm-gen-overflow.pdf")]
    public void RejectsSyntax(string name)
    {
        var ex = Assert.Throws<PdfObjException>(() => Open(Fixture(name)));
        Assert.Equal(PdfObjException.Syntax().Message, ex.Message);
    }

    /// <summary>Mobile signer (PdfIncremental.finish) hybrid суурин дээр classic хүснэгт + /Prev бичнэ, /XRefStm-ийг дамжуулахгүй.</summary>
    [Fact]
    public void MobileSignatureIsSignaturesOnly()
    {
        var doc = Fixture("02-hybrid-signed-mobile.pdf");
        Assert.Equal(HybridSignedEnd, doc.Length);
        Assert.Equal(HybridBaseEnd, Fixture("01-hybrid-base.pdf").Length);
        var got = Later(doc, HybridBaseEnd);
        Assert.True(got.SignaturesOnly);
        Assert.Equal(1, got.Signatures);
        // prod (own-signer профайл): mobile signer-ийн яг хэлбэр.
        var own = new Revisions(doc, Known(doc), ownProfile: true).Later(HybridBaseEnd);
        Assert.True(own.SignaturesOnly);
        Assert.Equal(1, own.Signatures);
    }

    // ── Signer-ийн уншигч (PdfDocument — Prepare/Seal ба Extract): ижил дүрмээр нийлүүлж, validator-ийн татгалзахыг татгалзана ──

    [Theory]
    [InlineData("01-hybrid-base.pdf")]
    [InlineData("02-hybrid-signed-mobile.pdf")]
    [InlineData("04-hybrid-same-entry.pdf")]
    [InlineData("07-hybrid-later-modifies.pdf")]
    public void ReaderOpens(string name)
    {
        var doc = PdfDocument.Open(Fixture(name));
        Assert.Equal("table", doc.XrefType);
        var font = doc.Resolve(default, new ObjPtr(5, 0));
        Assert.Equal(PdfKind.Dict, font.Kind);
        Assert.Equal("Helvetica", font.Key("BaseFont").Name);
        Assert.Equal(PdfKind.Dict, doc.Trailer.Key("Root").Kind);
    }

    [Theory]
    [InlineData("03-hybrid-conflict.pdf")]
    [InlineData("05-hybrid-xrefstm-out-of-range.pdf")]
    [InlineData("06-hybrid-xrefstm-not-xref.pdf")]
    [InlineData("08-hybrid-later-xrefstm-into-signed.pdf")]
    [InlineData("09-hybrid-stream-free-hides-older.pdf")]
    [InlineData("10-hybrid-stm-beyond-size.pdf")]
    [InlineData("11-hybrid-stm-prev.pdf")]
    [InlineData("12-hybrid-stm-root.pdf")]
    [InlineData("13-hybrid-xrefstm-alias.pdf")]
    [InlineData("14-hybrid-stm-container-beyond-size.pdf")]
    [InlineData("15-hybrid-stm-gen-overflow.pdf")]
    public void ReaderRefuses(string name)
    {
        Assert.ThrowsAny<PdfFormatException>(() => PdfDocument.Open(Fixture(name)));
        var ex = Assert.Throws<EidPadesException>(() => EidPades.Prepare(Fixture(name), PrepOpts()));
        Assert.Equal("PDF_INVALID", ex.RawCode);
    }

    /// <summary>
    /// XRefStm stream-ийн толинд мөрийн бус түлхүүр (/Prev — pdf.js дагадаг) → уншигч татгалзана. 01-ийн stream (431) нь хүснэгтийн
    /// (545) өмнө, хүснэгтийн мөрүүд түүнээс өмнөх объектуудынх тул 7 байт оруулахад зөвхөн startxref шилжинэ; хяналт — 7 зай.
    /// </summary>
    [Theory]
    [InlineData("/Prev 0", false)]
    [InlineData("       ", true)]
    public void ReaderXrefStmDictKeys(string insert, bool opens)
    {
        var s = Encoding.Latin1.GetString(Fixture("01-hybrid-base.pdf"));
        Assert.Contains("<</Type/XRef/Size 8/", s, StringComparison.Ordinal);
        Assert.EndsWith("startxref\n545\n%%EOF\n", s, StringComparison.Ordinal);
        var doc = Encoding.Latin1.GetBytes(s.Replace("<</Type/XRef/Size 8/", "<</Type/XRef/Size 8" + insert + "/", StringComparison.Ordinal)
            .Replace("startxref\n545\n", "startxref\n552\n", StringComparison.Ordinal));
        if (opens)
            Assert.Equal("Helvetica", PdfDocument.Open(doc).Resolve(default, new ObjPtr(5, 0)).Key("BaseFont").Name);
        else
            Assert.ThrowsAny<PdfFormatException>(() => PdfDocument.Open(doc));
    }

    private static PrepareOptions PrepOpts()
    {
        byte[] Pem(string n) => X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(Fixtures.Golden, "pki", n))).RawData;
        return new PrepareOptions { SignerCert = Pem("citizen.pem"), Chain = new[] { Pem("04.pem"), Pem("03.pem"), Pem("02.pem") } };
    }

    /// <summary>
    /// Hybrid суурин дээрх манай гарын үсгийн revision (R6): classic хүснэгт + /Prev (hybrid хүснэгтийн байрлал), /XRefStm-гүй —
    /// 02-ийн хэлбэр; шинэ дугаар stream-ийн объекттой давхцахгүй (/Size 8-аас), validator (own ба өргөн профайл) зөвхөн гарын үсэг
    /// гэж ангилна.
    /// </summary>
    [Fact]
    public void PrepareOnHybridWritesClassicRevision()
    {
        var input = Fixture("01-hybrid-base.pdf");
        Assert.NotEmpty(EidPades.Prepare(input, PrepOpts()).Dtbs); // Prechecks + бүтэн Prepare hybrid оролтыг хүлээн авна
        var pdf = SignatureRevision.Prepare(input, new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.FromHours(8)), "TEST", "").Pdf;
        Assert.True(pdf.AsSpan(0, input.Length).SequenceEqual(input));
        var tail = Encoding.Latin1.GetString(pdf, input.Length, pdf.Length - input.Length);
        Assert.Contains("\nxref\n", tail, StringComparison.Ordinal);
        Assert.Contains("/Prev 545 >>", tail, StringComparison.Ordinal);
        Assert.DoesNotContain("XRefStm", tail, StringComparison.Ordinal);
        Assert.DoesNotContain("/Type /XRef", tail, StringComparison.Ordinal);
        Assert.DoesNotContain("\n5 0 obj", tail, StringComparison.Ordinal);
        Assert.DoesNotContain("\n6 0 obj", tail, StringComparison.Ordinal);
        Assert.DoesNotContain("\n7 0 obj", tail, StringComparison.Ordinal);
        var got = Later(pdf, input.Length);
        Assert.True(got.SignaturesOnly);
        Assert.Equal(1, got.Signatures);
        var known = Known(pdf);
        Assert.Single(known);
        Assert.True(new Revisions(pdf, known, ownProfile: true).Later(input.Length).SignaturesOnly);
    }

    /// <summary>Extract (ValidatePdf-ийн уншигч) 02-ийн гарын үсгийг (8 0 obj, ByteRange [0 947 1013 581]) олно.</summary>
    [Fact]
    public void ExtractFindsMobileSignature()
    {
        var (sigs, _) = Extract.Run(Fixture("02-hybrid-signed-mobile.pdf"), CancellationToken.None);
        var sig = Assert.Single(sigs);
        Assert.Equal(8, sig.ObjNum);
        Assert.Equal(new long[] { 0, 947, 1013, 581 }, sig.ByteRange);
        Assert.True(sig.CoversWhole);
    }

    [Theory]
    [InlineData("07-hybrid-later-modifies.pdf")]
    [InlineData("08-hybrid-later-xrefstm-into-signed.pdf")]
    public void LaterSectionIsModification(string name)
    {
        // R5: гарын үсгийн дараах hybrid хэсэг аль ч профайлд өөрчлөлт (07 — stream-ээр 4-ийг солино, 08 — хуучин stream руу).
        var doc = Fixture(name);
        Assert.Equal(LaterChanges.Nothing, Later(doc, HybridSignedEnd));
        Assert.Equal(LaterChanges.Nothing, new Revisions(doc, Known(doc), ownProfile: true).Later(HybridSignedEnd));
    }
}
