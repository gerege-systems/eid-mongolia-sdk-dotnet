using System;
using System.Collections.Generic;
using System.IO;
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
    private const int HybridSignedEnd = 1537; // 02-hybrid-signed-mobile.pdf-ийн урт = ByteRange-ийн төгсгөл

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
    [InlineData("09-hybrid-stream-free-hides-older.pdf")]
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
    }

    [Theory]
    [InlineData("07-hybrid-later-modifies.pdf")]
    [InlineData("08-hybrid-later-xrefstm-into-signed.pdf")]
    public void LaterSectionIsModification(string name)
    {
        Assert.Equal(LaterChanges.Nothing, Later(Fixture(name), HybridSignedEnd));
    }
}
