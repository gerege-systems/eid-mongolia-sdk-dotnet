using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using GeregeSystems.EidMongolia.Pades.Crypto;
using GeregeSystems.EidMongolia.Pades.Pdf;
using GeregeSystems.EidMongolia.Pades.Validation;
using Xunit;

namespace GeregeSystems.EidMongolia.Pades.Tests;

/// <summary>
/// Go reference v0.33.0 (validate corpus v16)-ийн дүрмүүд нэгж түвшинд: CRL-ийн хүрээ (RFC 5280 §6.3.3), delegated OCSP
/// responder, цуцлалтын нэгтгэл ба TSA-ийн benign шалтгаан, predictor /Columns ба ObjStm-ийн хязгаар, /Extends, StreamGuard,
/// xref хүснэгтийн сийрэг цуглуулалт. Баримтын түвшний тайлан — ValidatePdfCorpusTests (корпус v17, 124 тохиолдол).
/// </summary>
public class ValidatorV16Tests
{
    private static byte[] L(string s) => Encoding.Latin1.GetBytes(s);

    private static readonly X509Certificate2 Citizen = RevocationTests.Cert("citizen");
    private static readonly X509Certificate2 Ca04 = RevocationTests.Cert("04");
    private static readonly ValCert VCitizen = ValCert.Parse(Citizen.RawData);
    private static readonly ValCert V04 = ValCert.Parse(Ca04.RawData);
    private static readonly DateTimeOffset T = new(2026, 10, 14, 4, 0, 0, TimeSpan.Zero);

    // ── CRL scope ──

    private sealed record Ext(string Oid, bool Critical, byte[] Value);

    private sealed record Entry(BigInteger Serial, DateTimeOffset Time, Ext[] Exts);

    private static void WriteExt(AsnWriter w, Ext e)
    {
        using (w.PushSequence())
        {
            w.WriteObjectIdentifier(e.Oid);
            if (e.Critical) w.WriteBoolean(true);
            w.WriteOctetString(e.Value);
        }
    }

    private static byte[] Der(Action<AsnWriter> f)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        f(w);
        return w.Encode();
    }

    private static Ext Aki(bool critical = false) => new("2.5.29.35", critical, Der(w =>
    {
        using (w.PushSequence())
        {
            var ski = Ca04.Extensions["2.5.29.14"] as X509SubjectKeyIdentifierExtension;
            w.WriteOctetString(Convert.FromHexString(ski!.SubjectKeyIdentifier!), new Asn1Tag(TagClass.ContextSpecific, 0));
        }
    }));

    private static readonly Ext CrlNumber = new("2.5.29.20", false, Der(w => w.WriteInteger(7)));

    private static Ext Reason(int r) => new("2.5.29.21", false, new byte[] { 0x0a, 0x01, (byte)r });

    /// <summary>04-ийн түлхүүрээр зурсан v2 CRL (thisUpdate T−1ц, nextUpdate T+30х).</summary>
    private static byte[] Crl(IEnumerable<Ext> exts, params Entry[] entries)
    {
        var tbs = Der(w =>
        {
            using (w.PushSequence())
            {
                w.WriteInteger(1);
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier("1.2.840.113549.1.1.11");
                    w.WriteNull();
                }
                w.WriteEncodedValue(Ca04.SubjectName.RawData);
                w.WriteUtcTime(T.AddHours(-1));
                w.WriteUtcTime(T.AddDays(30));
                if (entries.Length > 0)
                {
                    using (w.PushSequence())
                    {
                        foreach (var e in entries)
                        {
                            using (w.PushSequence())
                            {
                                w.WriteInteger(e.Serial);
                                w.WriteUtcTime(e.Time);
                                if (e.Exts.Length > 0)
                                {
                                    using (w.PushSequence())
                                    {
                                        foreach (var x in e.Exts) WriteExt(w, x);
                                    }
                                }
                            }
                        }
                    }
                }
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                using (w.PushSequence())
                {
                    foreach (var x in exts) WriteExt(w, x);
                }
            }
        });
        using var key = RevocationTests.WithKey("04").GetRSAPrivateKey()!;
        var sig = key.SignData(tbs, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return Der(w =>
        {
            using (w.PushSequence())
            {
                w.WriteEncodedValue(tbs);
                using (w.PushSequence())
                {
                    w.WriteObjectIdentifier("1.2.840.113549.1.1.11");
                    w.WriteNull();
                }
                w.WriteBitString(sig);
            }
        });
    }

    /// <summary>IssuingDistributionPoint (critical): distributionPoint fullName URI, onlyContainsUserCerts/CACerts, onlySomeReasons, indirectCRL.</summary>
    private static Ext Idp(string? uri, bool user = false, bool ca = false, bool someReasons = false, bool indirect = false) =>
        new("2.5.29.28", true, Der(w =>
        {
            using (w.PushSequence())
            {
                if (uri is not null)
                {
                    using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                    using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true)))
                        w.WriteCharacterString(UniversalTagNumber.IA5String, uri, new Asn1Tag(TagClass.ContextSpecific, 6));
                }
                if (user) w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 1));
                if (ca) w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 2));
                if (someReasons) w.WriteBitString(new byte[] { 0x60 }, 5, new Asn1Tag(TagClass.ContextSpecific, 3));
                if (indirect) w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 4));
            }
        }));

    private static string CitizenCdp => VCitizen.CrlDps[0];

    private static CrlScope Scope(byte[] der)
    {
        var crl = ValRevocation.ParseCrl(der);
        Assert.NotNull(crl);
        return ValRevocation.CrlScopeOf(crl!, VCitizen, V04);
    }

    private static Ext[] ScopeCase(string name) => name switch
    {
        "national-shape" => new[] { Aki(), CrlNumber },
        "noncritical-ext" => new[] { Aki(), new Ext("1.2.3.4", false, new byte[] { 5, 0 }) },
        "unknown-critical" => new[] { Aki(), new Ext("1.2.3.4", true, new byte[] { 5, 0 }) },
        "delta" => new[] { Aki(), new Ext("2.5.29.27", true, Der(w => w.WriteInteger(6))) },
        "idp-user-certs" => new[] { Idp(CitizenCdp, user: true) },
        "idp-no-name" => new[] { Idp(null) },
        "idp-ca-certs" => new[] { Idp(CitizenCdp, ca: true) },
        "idp-other-dp" => new[] { Idp("http://crl.pki.test/04-part2.crl") },
        "idp-some-reasons" => new[] { Idp(CitizenCdp, someReasons: true) },
        "idp-indirect" => new[] { Idp(CitizenCdp, indirect: true) },
        "idp-user-and-ca" => new[] { Idp(CitizenCdp, user: true, ca: true) },
        _ => throw new ArgumentException(name),
    };

    [Theory]
    [InlineData("national-shape", "Complete")]
    [InlineData("noncritical-ext", "Complete")]
    [InlineData("unknown-critical", "OutOfScope")]
    [InlineData("delta", "Partial")]
    [InlineData("idp-user-certs", "Complete")]
    [InlineData("idp-no-name", "Complete")]
    [InlineData("idp-ca-certs", "OutOfScope")]
    [InlineData("idp-other-dp", "OutOfScope")]
    [InlineData("idp-some-reasons", "Partial")]
    [InlineData("idp-indirect", "OutOfScope")]
    [InlineData("idp-user-and-ca", "OutOfScope")]
    public void CrlScopeRules(string name, string want)
    {
        Assert.Equal(want, Scope(Crl(ScopeCase(name), Array.Empty<Entry>())).ToString());
    }

    [Fact]
    public void CrlEntryExtensionsDecideScope()
    {
        var other = new BigInteger(424242);
        Entry E(Ext x) => new(other, T, new[] { x });
        Assert.Equal(CrlScope.Complete, Scope(Crl(new[] { Aki() }, E(new Ext("2.5.29.24", false, Der(w => w.WriteGeneralizedTime(T)))))));
        Assert.Equal(CrlScope.OutOfScope, Scope(Crl(new[] { Aki() }, E(new Ext("2.5.29.29", false, new byte[] { 0x30, 0 })))));
        Assert.Equal(CrlScope.OutOfScope, Scope(Crl(new[] { Aki() }, E(new Ext("1.2.3.4", true, new byte[] { 5, 0 })))));
        // Critical AKI — Go x509.ParseRevocationList татгалзана.
        Assert.Null(ValRevocation.ParseCrl(Crl(new[] { Aki(critical: true) }, Array.Empty<Entry>())));
    }

    [Fact]
    public void RevokedInRespectsScopeAndReason()
    {
        var serial = Cms.Serial(Citizen);
        var full = ValRevocation.ParseCrl(Crl(new[] { Aki() }, new Entry(serial, T.AddHours(-2), new[] { Reason(1) })))!;
        var hit = ValRevocation.CrlRevokedIn(full, VCitizen, CrlScope.Complete);
        Assert.NotNull(hit);
        Assert.Equal(1L, hit!.Value.Reason);
        Assert.Null(ValRevocation.CrlRevokedIn(full, VCitizen, CrlScope.OutOfScope));
        // Partial CRL: removeFromCRL (8) нь цуцлалт биш; бусад шалтгаан — цуцлалт.
        var delta = new[] { Aki(), new Ext("2.5.29.27", true, Der(w => w.WriteInteger(6))) };
        var removed = ValRevocation.ParseCrl(Crl(delta, new Entry(serial, T, new[] { Reason(8) })))!;
        Assert.Equal(CrlScope.Partial, ValRevocation.CrlScopeOf(removed, VCitizen, V04));
        Assert.Null(ValRevocation.CrlRevokedIn(removed, VCitizen, CrlScope.Partial));
        var listed = ValRevocation.ParseCrl(Crl(delta, new Entry(serial, T, new[] { Reason(1) })))!;
        Assert.NotNull(ValRevocation.CrlRevokedIn(listed, VCitizen, CrlScope.Partial));
        // reasonCode-гүй мөр — 0 (unspecified).
        var noReason = ValRevocation.ParseCrl(Crl(new[] { Aki() }, new Entry(serial, T, Array.Empty<Ext>())))!;
        Assert.Equal(0L, ValRevocation.CrlRevokedIn(noReason, VCitizen, CrlScope.Complete)!.Value.Reason);
    }

    // ── delegated OCSP responder ──

    private static ValCert Responder(string issuer, bool eku = true, bool nocheck = true)
    {
        var ca = RevocationTests.WithKey(issuer);
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Test OCSP Responder", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (eku) req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.9") }, false));
        if (nocheck) req.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.48.1.5", new byte[] { 0x05, 0x00 }, false));
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var c = req.Create(ca, ca.NotBefore.AddDays(1), ca.NotAfter.AddDays(-1), new byte[] { 0x0b, 0x0c, 0x0d });
        return ValCert.Parse(c.RawData);
    }

    private static GoTime Mid(ValCert c) => GoTime.FromUnixMs((c.NotBefore.UnixMs + c.NotAfter.UnixMs) / 2);

    [Fact]
    public void DelegatedResponderRules()
    {
        var ok = Responder("04");
        Assert.True(ValRevocation.ResponderOk(null, GoTime.Zero, V04));
        Assert.True(ValRevocation.ResponderOk(V04, GoTime.Zero, V04));
        Assert.True(ValRevocation.ResponderOk(ok, Mid(ok), V04));
        Assert.False(ValRevocation.ResponderOk(ok, GoTime.FromUnixMs(ok.NotAfter.UnixMs + 1000), V04)); // producedAt-д хүчингүй
        Assert.False(ValRevocation.ResponderOk(ok, GoTime.Zero, V04));
        var noCheck = Responder("04", nocheck: false);
        Assert.False(ValRevocation.ResponderOk(noCheck, Mid(noCheck), V04));
        var noEku = Responder("04", eku: false);
        Assert.False(ValRevocation.ResponderOk(noEku, Mid(noEku), V04));
        var other = Responder("03");
        Assert.False(ValRevocation.ResponderOk(other, Mid(other), V04));
    }

    // ── цуцлалтын нэгтгэл, TSA ──

    [Fact]
    public void AddRevocationKeepsEarliestAndCompromiseReason()
    {
        var t0 = GoTime.FromDateTimeOffset(T);
        var st = default(CertStatusResult).AddRevocation(t0.AddMs(5000), ValRevocation.ReasonCessationOfOperation);
        Assert.True(st.Issued && st.Revoked);
        Assert.Equal(ValRevocation.ReasonCessationOfOperation, st.Reason);
        st = st.AddRevocation(t0, 0);
        Assert.Equal<GoTime?>(t0, st.RevokedAt);
        Assert.Equal(0L, st.Reason);
        st = st.AddRevocation(t0.AddMs(-1000), ValRevocation.ReasonSuperseded);
        Assert.Equal<GoTime?>(t0.AddMs(-1000), st.RevokedAt);
        Assert.Equal(0L, st.Reason); // benign нь benign бусыг дарахгүй
        var benign = default(CertStatusResult).AddRevocation(t0, ValRevocation.ReasonSuperseded).AddRevocation(t0, ValRevocation.ReasonAffiliationChanged);
        Assert.True(ValRevocation.BenignReason(benign.Reason));
    }

    [Theory]
    [InlineData(1000L, 3L, true)]
    [InlineData(1000L, 4L, true)]
    [InlineData(1000L, 5L, true)]
    [InlineData(0L, 5L, false)] // genTime-д — хойш биш
    [InlineData(-1000L, 4L, false)]
    [InlineData(1000L, 0L, false)]
    [InlineData(1000L, 1L, false)]
    [InlineData(1000L, 2L, false)]
    [InlineData(1000L, 8L, false)]
    public void BenignTsaRevocation(long afterMs, long reason, bool want)
    {
        var gen = GoTime.FromDateTimeOffset(T);
        Assert.Equal(want, ValRevocation.BenignTsaRevocation(gen.AddMs(afterMs), reason, gen));
    }

    // ── бүтцийн шалгалт ──

    private static bool Rejected(byte[] doc)
    {
        try
        {
            Structure.Check(doc);
            return false;
        }
        catch (PdfStructureException)
        {
            return true;
        }
    }

    private static byte[] DictDoc(string dict) => L("%PDF-1.4\n1 0 obj\n<< /Type /XObject " + dict + " >>\nendobj\n%%EOF\n");

    private static byte[] XrefStmDoc(string dict) =>
        L("%PDF-1.5\n1 0 obj\n<< /Type /XRef /Size 1 /W [1 1 1] " + dict + " /Length 0 >>\nstream\n\nendstream\nendobj\n%%EOF\n");

    [Theory]
    [InlineData("/DecodeParms << /Predictor 12 /Columns 1048576 >>", false)]
    [InlineData("/DecodeParms << /Predictor 12 /Columns 1048577 >>", true)]
    [InlineData("/DecodeParms << /Columns 0 >>", true)]
    [InlineData("/DecodeParms << /Columns 1.5 >>", true)]
    [InlineData("/DecodeParms << /Columns /Big >>", true)]
    [InlineData("/DecodeParms << /Columns 5 0 R >>", true)]
    [InlineData("/DecodeParms << /Predictor 5 0 R >>", true)]
    [InlineData("/DecodeParms [5 0 R]", true)]
    [InlineData("/DecodeParms [null << /Columns 2097152 >>]", true)]
    [InlineData("/DecodeParms [null << /Columns 8 >>]", false)]
    [InlineData("/DecodeParms << /JBIG2Globals 5 0 R >>", false)]
    public void PredictorColumnsInAnyDictionary(string dict, bool rejected)
    {
        Assert.Equal(rejected, Rejected(DictDoc(dict)));
    }

    [Theory]
    [InlineData("/DecodeParms << /Predictor 12 /Columns 64 >>", false)]
    [InlineData("/DecodeParms << /Predictor 12 /Columns 65 >>", true)]
    [InlineData("/DecodeParms << /Predictor 12 /Columns 5 /JBIG2Globals 5 0 R >>", true)]
    public void PredictorColumnsInXrefStreams(string dict, bool rejected)
    {
        Assert.Equal(rejected, Rejected(XrefStmDoc(dict)));
    }

    /// <summary>/DecodeParms массивын лавлагаа зөвхөн зургийн кодекийнх бол зөвшөөрөгдөнө (Go TestCheckStructureImageParmsRef).</summary>
    [Theory]
    [InlineData("/Filter [/FlateDecode /DCTDecode] /DecodeParms [null 2 0 R]", false)] // scanner image: Flate + DCT, [null ref]
    [InlineData("/DecodeParms [null 2 0 R] /Filter [/FlateDecode /DCTDecode]", false)] // /DecodeParms before /Filter
    [InlineData("/Filter [/JBIG2Decode] /DecodeParms [2 0 R]", false)] // single image codec
    [InlineData("/Filter [/CCITTFaxDecode /JPXDecode] /DecodeParms [2 0 R 2 0 R]", false)] // CCITT and JPX
    [InlineData("/Filter [/FlateDecode /DCTDecode] /DecodeParms [<< /Predictor 12 /Columns 8 >> 2 0 R]", false)] // a direct parameter dictionary before the reference
    [InlineData("/Filter [/FlateDecode /DCTDecode] /DecodeParms [2 0 R null]", true)] // the reference belongs to FlateDecode
    [InlineData("/Filter [/DCTDecode /FlateDecode] /DecodeParms [2 0 R 2 0 R]", true)] // both elements, one FlateDecode
    [InlineData("/Filter [/LZWDecode] /DecodeParms [2 0 R]", true)] // other filter name
    [InlineData("/Filter [/DCT] /DecodeParms [2 0 R]", true)] // abbreviated filter name
    [InlineData("/DecodeParms [2 0 R]", true)] // no /Filter
    [InlineData("/Filter /DCTDecode /DecodeParms [2 0 R]", true)] // /Filter is a name
    [InlineData("/Filter 2 0 R /DecodeParms [2 0 R]", true)] // /Filter is a reference
    [InlineData("/Filter [2 0 R /DCTDecode] /DecodeParms [null 2 0 R]", true)] // /Filter holds a reference
    [InlineData("/Filter [null /DCTDecode] /DecodeParms [null 2 0 R]", true)] // /Filter holds a null
    [InlineData("/Filter [[/FlateDecode] /DCTDecode] /DecodeParms [null 2 0 R]", true)] // /Filter holds an array
    [InlineData("/Filter [/DCTDecode] /DecodeParms [null 2 0 R]", true)] // more parameters than filters
    [InlineData("/Filter [/DCTDecode] /Filter [/FlateDecode] /DecodeParms [2 0 R]", true)] // the last duplicate /Filter counts
    [InlineData("/Filter [/DCTDecode] /Filter null /DecodeParms [2 0 R]", true)] // a duplicate /Filter null
    [InlineData("/Filter [/FlateDecode /DCTDecode] /DecodeParms [5 2 0 R]", true)] // a scalar parameter element
    [InlineData("/Filter [/DCTDecode] /DecodeParms [<< /Columns 2 0 R >>]", true)] // /Columns reference beside an image codec
    [InlineData("/Filter [/DCTDecode] /DecodeParms [<< /Columns 1048577 >>]", true)] // /Columns over the limit beside an image codec
    [InlineData("/Type /ObjStm /N 1 /First 4 /Filter [/DCTDecode] /DecodeParms [2 0 R]", true)] // /Type /ObjStm
    [InlineData("/Type /XRef /Size 1 /W [1 1 1] /Filter [/DCTDecode] /DecodeParms [2 0 R]", true)] // /Type /XRef
    public void ImageParmsReference(string dict, bool rejected)
    {
        Assert.Equal(rejected, Rejected(L("%PDF-1.7\n1 0 obj\n<< " + dict + " /Length 4 >>\nstream\nabcd\nendstream\nendobj\n2 0 obj\n<< >>\nendobj\n%%EOF\n")));
    }

    /// <summary>ObjStm-ийн толгой өөрийнхөө гишүүн рүү заана: уншигч алдаа өгнө (stack overflow процессыг унагах байсан).</summary>
    [Theory]
    [InlineData("/Length 3 0 R")]
    [InlineData("/Filter [/DCTDecode] /DecodeParms [3 0 R]")]
    public void ObjStmHeaderCycleFails(string dict)
    {
        var doc = ValidatePdfHardeningTests.XrefStreamPdf(dict, L("3 0 << >>"), 4);
        Assert.True(Rejected(doc));
        Assert.Throws<PdfFormatException>(() => PdfDocument.Open(doc).Resolve(default, new ObjPtr(3, 0)));
    }

    /// <summary>n ObjStm: i-р гишүүн (бүхэл 9) i-р агуулагчид, агуулагчийн /Length нь дараагийн гишүүн рүү заана.</summary>
    private static byte[] LengthChainDoc(int n)
    {
        var ms = new MemoryStream();
        void W(string s) => ms.Write(L(s));
        W("%PDF-1.5\n%" + new string('x', 300) + "\n");
        var offs = new long[2 * n + 3];
        for (int i = 1; i <= n; i++)
        {
            offs[n + i] = ms.Length;
            W($"{n + i} 0 obj\n<< /Type /ObjStm /N 1 /First 7 /Length {(i < n ? $"{i + 1} 0 R" : "9")} >>\nstream\n{i,4} 0 9 \nendstream\nendobj\n");
        }
        offs[2 * n + 1] = ms.Length;
        W($"{2 * n + 1} 0 obj\n<< /Type /Catalog >>\nendobj\n");
        offs[2 * n + 2] = ms.Length;
        W($"{2 * n + 2} 0 obj\n<< /Type /XRef /Size {2 * n + 3} /W [1 4 1] /Root {2 * n + 1} 0 R /Length {6 * (2 * n + 3)} >>\nstream\n");
        for (int id = 0; id < offs.Length; id++)
        {
            long f = id >= 1 && id <= n ? n + id : offs[id];
            ms.Write(new[] { (byte)(id == 0 ? 0 : id <= n ? 2 : 1), (byte)(f >> 24), (byte)(f >> 16), (byte)(f >> 8), (byte)f, (byte)0 });
        }
        W($"\nendstream\nendobj\nstartxref\n{offs[2 * n + 2]}\n%%EOF\n");
        return ms.ToArray();
    }

    [Fact]
    public void ObjStmHeaderChainIsBounded()
    {
        Assert.Equal(9, PdfDocument.Open(LengthChainDoc(20)).Resolve(default, new ObjPtr(1, 0)).Int64);
        Assert.Throws<PdfFormatException>(() => PdfDocument.Open(LengthChainDoc(1000)).Resolve(default, new ObjPtr(1, 0)));
    }

    /// <summary>Шахаагүй ObjStm, n гишүүн (бүгд /First-д): Σ хос² ≤ 2^25 → 5 792 зөвшөөрөгдөнө, 5 793 — үгүй.</summary>
    private static byte[] ObjStmDoc(int n)
    {
        var head = new StringBuilder();
        for (int i = 0; i < n; i++) head.Append(i + 2).Append(" 0 ");
        var data = head.ToString() + "<< >>";
        return L($"%PDF-1.5\n1 0 obj\n<< /Type /ObjStm /N {n} /First {head.Length} /Length {data.Length} >>\nstream\n{data}\nendstream\nendobj\n%%EOF\n");
    }

    [Fact]
    public void ObjStmPairReadsBound()
    {
        Assert.False(Rejected(ObjStmDoc(5792)));
        Assert.True(Rejected(ObjStmDoc(5793)));
    }

    [Fact]
    public void ObjStmWithExtendsIsRejected()
    {
        var data = L("3 0 << >>");
        Assert.False(Rejected(ValidatePdfHardeningTests.XrefStreamPdf("", data, 4)));
        Assert.True(Rejected(ValidatePdfHardeningTests.XrefStreamPdf("/Extends 1 0 R", data, 4)));
        Assert.True(Rejected(ValidatePdfHardeningTests.XrefStreamPdf("/Extends null", data, 4)));
    }

    // ── StreamGuard ──

    /// <summary>Сонгодог xref-тэй PDF: objs[i] — (i+1)-р объектын бие.</summary>
    private static byte[] TableDoc(params string[] objs)
    {
        var ms = new MemoryStream();
        void W(string s) => ms.Write(L(s));
        W("%PDF-1.4\n%" + new string('x', 300) + "\n");
        var offs = new List<long>();
        for (int i = 0; i < objs.Length; i++)
        {
            offs.Add(ms.Length);
            W($"{i + 1} 0 obj\n{objs[i]}\nendobj\n");
        }
        long xref = ms.Length;
        W($"xref\n0 {objs.Length + 1}\n0000000000 65535 f \n");
        foreach (var o in offs) W(o.ToString("D10", System.Globalization.CultureInfo.InvariantCulture) + " 00000 n \n");
        W($"trailer\n<< /Size {objs.Length + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        return ms.ToArray();
    }

    private static string Stream(string dict) => "<< " + dict + " >>\nstream\nabc\nendstream";

    [Fact]
    public void StreamGuardRules()
    {
        var r = PdfDocument.Open(TableDoc(
            "<< /Type /Catalog >>", // 1
            "3", // 2 — /Length объект
            new string(' ', 5000) + "3", // 3 — 4 KiB-аас их уншилт
            Stream("/Length 3"), // 4
            Stream("/Length 2 0 R"), // 5
            Stream("/Length 3 0 R"), // 6
            Stream("/Length 3 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 1 >>"), // 7
            Stream("/Length 3 /DecodeParms << /Predictor 1 >>"), // 8
            Stream("/Length 3 /Filter [2 0 R]"), // 9
            Stream("/Length 3 /DecodeParms null"), // 10
            Stream("/Length 99 0 R"), // 11 — бүртгэлгүй
            Stream("/Length 3 /DecodeParms [<< /Predictor 2 >>]"), // 12
            Stream("/Length 3 /DecodeParms << /JBIG2Globals 2 0 R >>"), // 13
            Stream("/Length 3 /Resources << /X 2 0 R >>"))); // 14
        var g = new StreamGuard(r);
        bool Unsafe(uint id) => g.Unsafe(r.Resolve(new ObjPtr(id, 0), new ObjPtr(id, 0)));
        Assert.False(Unsafe(1)); // stream биш
        Assert.False(Unsafe(4));
        Assert.False(Unsafe(5));
        Assert.True(Unsafe(6));
        Assert.True(Unsafe(7));
        Assert.False(Unsafe(8));
        Assert.True(Unsafe(9));
        Assert.False(Unsafe(10));
        Assert.True(Unsafe(11));
        Assert.True(Unsafe(12));
        Assert.True(Unsafe(13));
        Assert.False(Unsafe(14));
    }

    [Fact]
    public void StreamGuardRefusesHeaderReferenceIntoObjectStream()
    {
        // obj 3 нь ObjStm 4-ийн гишүүн; ObjStm-ийн /DecodeParms түүн рүү заана.
        var r = PdfDocument.Open(ValidatePdfHardeningTests.XrefStreamPdf("/DecodeParms << /JBIG2Globals 3 0 R >>", L("3 0 << >>"), 4));
        Assert.True(new StreamGuard(r).Unsafe(r.Resolve(new ObjPtr(4, 0), new ObjPtr(4, 0))));
    }

    // ── xref хүснэгт ──

    private static byte[] SparseXref(string size)
    {
        var head = "%PDF-1.4\n%" + new string('x', 300) + "\n";
        int off1 = head.Length;
        var body = head + "1 0 obj\n<< /Type /Catalog >>\nendobj\n";
        int xref = body.Length;
        return L(body + $"xref\n0 2\n0000000000 65535 f \n{off1:D10} 00000 n \n8000000 1\n0000000010 00000 n \n" +
            $"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
    }

    [Fact]
    public void XrefTableIsCutToSizeWithoutGrowing()
    {
        var r = PdfDocument.Open(SparseXref("2"));
        Assert.Equal(2, r.Xref.Count);
        Assert.Equal(PdfKind.Dict, r.Resolve(new ObjPtr(1, 0), new ObjPtr(1, 0)).Kind);
        Assert.Throws<PdfFormatException>(() => PdfDocument.Open(SparseXref("-1")));
    }
}
