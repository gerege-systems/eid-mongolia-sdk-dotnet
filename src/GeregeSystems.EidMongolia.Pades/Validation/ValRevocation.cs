using System;
using System.Collections.Generic;
using System.Numerics;

namespace GeregeSystems.EidMongolia.Pades.Validation;

/// <summary>Задалсан CRL (TS ParsedCRL).</summary>
internal sealed class ValCrl
{
    public byte[] RawIssuer { get; init; } = Array.Empty<byte>();
    public byte[] Tbs { get; init; } = Array.Empty<byte>();
    public Asn1Node SigAlg { get; init; } = null!;
    public byte[] Sig { get; init; } = Array.Empty<byte>();
    public GoTime ThisUpdate { get; init; }

    /// <summary>Тэг — байхгүй.</summary>
    public GoTime NextUpdate { get; init; }

    /// <summary>authorityKeyIdentifier-ийн keyIdentifier (хоосон — байхгүй).</summary>
    public byte[] AuthorityKeyId { get; init; } = Array.Empty<byte>();

    /// <summary>crlExtensions (Go RevocationList.Extensions).</summary>
    public List<ValExtension> Extensions { get; } = new();

    /// <summary>revokedCertificates (Go RevocationList.RevokedCertificateEntries).</summary>
    public List<ValCrlEntry> Revoked { get; } = new();
}

/// <summary>CRL-ийн нэг мөр: serial, цаг, reasonCode (алга бол 0 = unspecified), мөрийн өргөтгөлүүд.</summary>
internal sealed record ValCrlEntry(BigInteger Serial, GoTime Time, long Reason, List<ValExtension> Extensions);

/// <summary>CRL нь тухайн гэрчилгээний цуцлалтыг хэр хамрах вэ (Go validate.CRLScope; RFC 5280 §5.2, §6.3.3).</summary>
internal enum CrlScope
{
    /// <summary>Энэ гэрчилгээнд хамаарахгүй — ямар ч нотолгоо (good ч, revoked ч) болохгүй.</summary>
    OutOfScope,

    /// <summary>Олгогчийн бүрэн CRL, хүрээ нь гэрчилгээг агуулна: жагсаалтад байвал revoked, үгүй бол (шинэлэг бол) good.</summary>
    Complete,

    /// <summary>Хүрээ нь гэрчилгээг агуулах боловч бүх шалтгааныг хамрахгүй (delta, onlySomeReasons): зөвхөн revoked.</summary>
    Partial,
}

/// <summary>OCSP SingleResponse (TS OCSPResp).</summary>
internal sealed class ValOcspResp
{
    public string Status { get; init; } = "";
    public BigInteger Serial { get; init; }
    public PreciseTime ThisUpdate { get; init; }
    public PreciseTime? NextUpdate { get; init; }
    public PreciseTime? RevokedAt { get; init; }

    /// <summary>RevokedInfo.revocationReason (CRLReason; алга бол 0 = unspecified).</summary>
    public long Reason { get; init; }

    /// <summary>ResponseData.producedAt.</summary>
    public GoTime ProducedAt { get; init; }
    public ValCert? Certificate { get; init; }
}

/// <summary>OCSP задрахгүй / шалгалт унав (TS-д throw).</summary>
internal sealed class ValOcspException : Exception
{
    public ValOcspException(string message) : base(message) { }
}

/// <summary>
/// Цуцлалтын нотолгооны (OCSP/CRL) шинэлэг байдал ба тохирлын дүрэм — TS SDK src/pades/revocation.ts ба ltv.ts-ийн OCSP
/// задлагч (Go validate.FreshAt / OCSPCertIDMatches / CRLFor / CRLListed, x/crypto/ocsp ParseResponseForCert)-ийн порт. Энэ
/// нь PAdES LTV-ийн 24 цагийн дүрэм (RP checker-ийн 48 цагийн дүрэмтэй холихгүй).
/// </summary>
internal static class ValRevocation
{
    public const long MaxAgeMs = 24 * 3600_000L;
    public const long ClockSkewMs = 5 * 60_000L;
    private const string OidAki = "2.5.29.35";
    private const string OidOcspBasic = "1.3.6.1.5.5.7.48.1.1";

    /// <summary>SHA-1/MD5 гарын үсгийн алгоритм (Go CheckSignature татгалзана).</summary>
    public static readonly HashSet<string> Sha1Sig = new(StringComparer.Ordinal)
    {
        "1.2.840.113549.1.1.5", "1.2.840.10045.4.1", "1.2.840.10040.4.3", "1.2.840.113549.1.1.4",
    };

    private static readonly Dictionary<string, string> OcspHashes = new(StringComparer.Ordinal)
    {
        ["1.3.14.3.2.26"] = "SHA-1",
        ["2.16.840.1.101.3.4.2.1"] = "SHA-256",
        ["2.16.840.1.101.3.4.2.2"] = "SHA-384",
        ["2.16.840.1.101.3.4.2.3"] = "SHA-512",
    };

    /// <summary>Go validate.FreshAt.</summary>
    public static bool FreshAt(GoTime thisUpdate, GoTime nextUpdate, GoTime at, GoTime now)
    {
        if (thisUpdate.IsZero || GoTime.After(thisUpdate, now.AddMs(ClockSkewMs))) return false;
        if (!nextUpdate.IsZero && GoTime.Before(nextUpdate, at.AddMs(-ClockSkewMs))) return false;
        if (!GoTime.Before(thisUpdate, at.AddMs(-MaxAgeMs))) return true;
        return !nextUpdate.IsZero && !GoTime.After(thisUpdate, at);
    }

    /// <summary>OCSP SingleResponse-ийн thisUpdate/nextUpdate-ийг FreshAt-д.</summary>
    public static bool OcspFreshAt(ValOcspResp resp, GoTime at, GoTime now) =>
        FreshAt(GoTime.FromPrecise(resp.ThisUpdate), resp.NextUpdate is { } nu ? GoTime.FromPrecise(nu) : GoTime.Zero, at, now);

    /// <summary>Go validate.OCSPCertIDMatches.</summary>
    public static bool OcspCertIdMatches(byte[] der, ValCert cert, ValCert issuer)
    {
        try
        {
            var top = Asn1.Children(Asn1.Expect(Asn1.ReadNode(der), Asn1.Sequence, "OCSPResponse"));
            var st = Asn1.Expect(Asn1.At(top, 0), Asn1.Enumerated, "status");
            if (st.Value.Length != 1 || st.Value.Span[0] != 0) return false;
            var rb = Asn1.Children(Asn1.Expect(Asn1.At(Asn1.Children(Asn1.Expect(Asn1.At(top, 1), 0xa0, "responseBytes")), 0), Asn1.Sequence, "ResponseBytes"));
            Asn1.Expect(Asn1.At(rb, 0), Asn1.Oid, "responseType");
            var basic = Asn1.Children(Asn1.Expect(Asn1.ReadNode(Asn1.Expect(Asn1.At(rb, 1), Asn1.OctetString, "response").Value), Asn1.Sequence, "BasicOCSPResponse"));
            var tf = Asn1.Children(Asn1.Expect(Asn1.At(basic, 0), Asn1.Sequence, "tbsResponseData"));
            int i = 0;
            if (Asn1.At(tf, i)?.Tag == 0xa0) i++;
            if (Asn1.At(tf, i++) is null) return false; // responderID
            Asn1.Expect(Asn1.At(tf, i++), Asn1.GeneralizedTime, "producedAt");
            var singles = Asn1.Children(Asn1.Expect(Asn1.At(tf, i), Asn1.Sequence, "responses"));
            var serial = cert.SerialValue;
            bool found = false;
            foreach (var single in singles)
            {
                var cid = Asn1.Children(Asn1.Expect(Asn1.At(Asn1.Children(Asn1.Expect(single, Asn1.Sequence, "SingleResponse")), 0), Asn1.Sequence, "CertID"));
                var alg = Asn1.OidString(Asn1.Expect(Asn1.At(Asn1.Children(Asn1.Expect(Asn1.At(cid, 0), Asn1.Sequence, "hashAlgorithm")), 0), Asn1.Oid, "hash"));
                var nameHash = Asn1.Expect(Asn1.At(cid, 1), Asn1.OctetString, "issuerNameHash").Value;
                var keyHash = Asn1.Expect(Asn1.At(cid, 2), Asn1.OctetString, "issuerKeyHash").Value;
                if (Asn1.IntValue(Asn1.Expect(Asn1.At(cid, 3), Asn1.Integer, "serial").Value.Span) != serial) continue;
                if (!OcspHashes.TryGetValue(alg, out var h)) return false;
                if (!nameHash.Span.SequenceEqual(Asn1.Digest(h, issuer.RawSubject)) || !keyHash.Span.SequenceEqual(Asn1.Digest(h, issuer.PublicKey))) return false;
                found = true;
            }
            return found;
        }
        catch (Exception e) when (IsParse(e))
        {
            return false;
        }
    }

    internal static bool IsParse(Exception e) =>
        e is Asn1Exception or ValCertException or ValOcspException or ArgumentException or IndexOutOfRangeException or FormatException or OverflowException;

    private static bool IsTime(Asn1Node? n) => n is not null && (n.Tag == Asn1.UtcTime || n.Tag == Asn1.GeneralizedTime);

    /// <summary>x509.ParseRevocationList-ийн хэрэгтэй хэсэг; задрахгүй бол null.</summary>
    public static ValCrl? ParseCrl(byte[] der)
    {
        try
        {
            var top = Asn1.Children(Asn1.Expect(Asn1.ParseOne(der), Asn1.Sequence, "CertificateList"));
            var tbs = Asn1.Expect(Asn1.At(top, 0), Asn1.Sequence, "TBSCertList");
            var sigAlg = Asn1.Expect(Asn1.At(top, 1), Asn1.Sequence, "sigAlg");
            var sigBits = Asn1.Expect(Asn1.At(top, 2), Asn1.BitString, "sig");
            var f = Asn1.Children(tbs);
            int i = 0;
            if (Asn1.At(f, i)?.Tag == Asn1.Integer) i++;
            Asn1.Expect(Asn1.At(f, i++), Asn1.Sequence, "signature");
            var issuer = Asn1.Expect(Asn1.At(f, i++), Asn1.Sequence, "issuer");
            var tu = Asn1.At(f, i++);
            if (!IsTime(tu)) return null;
            var thisUpdate = GoTime.FromPrecise(Asn1.ParsePreciseTime(tu!));
            var nextUpdate = GoTime.Zero;
            if (IsTime(Asn1.At(f, i))) nextUpdate = GoTime.FromPrecise(Asn1.ParsePreciseTime(f[i++]));
            var revoked = new List<ValCrlEntry>();
            if (Asn1.At(f, i)?.Tag == Asn1.Sequence)
            {
                foreach (var e in Asn1.Children(f[i++]))
                {
                    var p = Asn1.Children(Asn1.Expect(e, Asn1.Sequence, "entry"));
                    var serial = Asn1.IntValue(Asn1.Expect(Asn1.At(p, 0), Asn1.Integer, "serial").Value.Span);
                    var at = GoTime.FromPrecise(Asn1.ParsePreciseTime(Asn1.At(p, 1) ?? throw new Asn1Exception("revocationDate")));
                    long reason = 0;
                    var exts = new List<ValExtension>();
                    // Go: crlEntryExtensions OPTIONAL SEQUENCE; reasonCode нь ENUMERATED (буруу бол CRL задрахгүй).
                    if (Asn1.At(p, 2)?.Tag == Asn1.Sequence)
                    {
                        foreach (var x in Asn1.Children(p[2]))
                        {
                            var ext = ParseExtension(x);
                            if (ext.Oid == OidEntryReasonCode) reason = ReadEnum(ext.Value);
                            exts.Add(ext);
                        }
                    }
                    revoked.Add(new ValCrlEntry(serial, at, reason, exts));
                }
            }
            byte[] aki = Array.Empty<byte>();
            var crlExts = new List<ValExtension>();
            if (Asn1.At(f, i)?.Tag == 0xa0)
            {
                foreach (var x in Asn1.Children(Asn1.Expect(Asn1.At(Asn1.Children(f[i]), 0), Asn1.Sequence, "extensions")))
                {
                    var ext = ParseExtension(x);
                    if (ext.Oid == OidAki)
                    {
                        // Go parseAuthorityKeyIdentifier: critical → алдаа; SEQUENCE-ийн эхний элемент [0] бол keyIdentifier.
                        if (ext.Critical) throw new Asn1Exception("authority key identifier marked critical");
                        var akid = Asn1.Expect(Asn1.ReadNode(ext.Value, 0), Asn1.Sequence, "AKI");
                        if (akid.Value.Length > 0 && akid.Value.Span[0] == 0x80) aki = Asn1.ReadNode(akid.Value, 0).Value.ToArray();
                    }
                    else if (ext.Oid == OidCrlNumber)
                    {
                        _ = ReadInteger(ext.Value, Asn1.Integer); // Go: «malformed crl number» → задрахгүй
                    }
                    crlExts.Add(ext);
                }
            }
            var crl = new ValCrl
            {
                RawIssuer = issuer.Raw.ToArray(),
                Tbs = tbs.Raw.ToArray(),
                SigAlg = sigAlg,
                Sig = sigBits.Value.Length > 0 ? sigBits.Value.Span[1..].ToArray() : Array.Empty<byte>(),
                ThisUpdate = thisUpdate,
                NextUpdate = nextUpdate,
                AuthorityKeyId = aki,
            };
            crl.Revoked.AddRange(revoked);
            crl.Extensions.AddRange(crlExts);
            return crl;
        }
        catch (Exception e) when (IsParse(e))
        {
            return null;
        }
    }

    /// <summary>Go x509 parseExtension: SEQUENCE { OID, [BOOLEAN critical — 0x00/0xff], OCTET STRING }; илүү элементийг тоохгүй.</summary>
    private static ValExtension ParseExtension(Asn1Node x)
    {
        var p = Asn1.Children(Asn1.Expect(x, Asn1.Sequence, "extension"));
        var oid = Asn1.OidString(Asn1.Expect(Asn1.At(p, 0), Asn1.Oid, "extnID"));
        int k = 1;
        bool critical = false;
        if (Asn1.At(p, k)?.Tag == Asn1.Boolean)
        {
            var b = p[k++].Value.Span;
            if (b.Length != 1 || (b[0] != 0 && b[0] != 0xff)) throw new Asn1Exception("extension critical field");
            critical = b[0] == 0xff;
        }
        return new ValExtension(oid, critical, Asn1.Expect(Asn1.At(p, k), Asn1.OctetString, "extnValue").Value);
    }

    /// <summary>
    /// cryptobyte ReadASN1Integer (big.Int) / ReadASN1Enum (int64): tag, хоосон биш, хамгийн богино хэлбэр (enum ≤ 8 байт);
    /// араас нь байгааг тоохгүй.
    /// </summary>
    private static BigInteger ReadInteger(ReadOnlyMemory<byte> der, int tag, bool int64 = false)
    {
        var n = Asn1.ReadNode(der, 0);
        var v = n.Value.Span;
        if (n.Tag != tag || v.Length == 0 || (int64 && v.Length > 8) ||
            (v.Length > 1 && ((v[0] == 0 && v[1] < 0x80) || (v[0] == 0xff && v[1] >= 0x80))))
            throw new Asn1Exception("asn1: malformed integer");
        return Asn1.IntValue(v);
    }

    private static long ReadEnum(ReadOnlyMemory<byte> der) => (long)ReadInteger(der, Asn1.Enumerated, int64: true);

    /// <summary>Go RevocationList.CheckSignatureFrom (SHA-1 татгалзана).</summary>
    private static bool CrlSignedBy(ValCrl crl, ValCert issuer)
    {
        if ((issuer.Version == 3 && !issuer.BasicConstraintsValid) || (issuer.BasicConstraintsValid && !issuer.IsCa)) return false;
        if (issuer.KeyUsage != 0 && (issuer.KeyUsage & (1 << 6)) == 0) return false;
        try
        {
            if (Sha1Sig.Contains(Asn1.OidString(Asn1.Children(crl.SigAlg)[0]))) return false;
        }
        catch (Exception e) when (IsParse(e))
        {
            return false;
        }
        return issuer.Verify(crl.SigAlg, crl.Tbs, crl.Sig);
    }

    private static byte[] SubjectKeyId(ValCert c)
    {
        if (c.Extension("2.5.29.14") is not { } v) return Array.Empty<byte>();
        try
        {
            var n = Asn1.ParseOne(v);
            return n.Tag == Asn1.OctetString ? n.Value.ToArray() : Array.Empty<byte>();
        }
        catch (Asn1Exception)
        {
            return Array.Empty<byte>();
        }
    }

    /// <summary>Go validate.CRLFor — crl нь cert-ийн бүрэн CRL бөгөөд хүрээ нь cert-ийг агуулна.</summary>
    public static bool CrlFor(ValCrl crl, ValCert cert, ValCert issuer) => CrlScopeOf(crl, cert, issuer) == CrlScope.Complete;

    /// <summary>
    /// Go validate.CRLScopeOf — RFC 5280 §6.3.3-ийн манай PKI-д хамаарах шалгалтууд: олгогч (нэр = cert.Issuer = issuer.Subject,
    /// AKI = issuer-ийн SKI хоёуланд байвал, issuer-ийн KeyUsage байвал cRLSign, гарын үсэг issuer-ийн түлхүүрээр); CRL-ийн
    /// өргөтгөл: AKI, CRL Number, Freshest CRL, AIA — мэдэгдэх, Delta CRL Indicator → Partial, Issuing Distribution Point →
    /// <see cref="IdpCovers"/>, бусад critical → OutOfScope; мөрийн өргөтгөл: reasonCode, invalidityDate — мэдэгдэх,
    /// certificateIssuer (indirect CRL) эсвэл бусад critical → OutOfScope; IDP-гүй CRL ба cert-ийн бүх DP reasons-аар
    /// хязгаарлагдсан → Partial.
    /// </summary>
    public static CrlScope CrlScopeOf(ValCrl crl, ValCert cert, ValCert issuer)
    {
        if (!crl.RawIssuer.AsSpan().SequenceEqual(cert.RawIssuer) || !crl.RawIssuer.AsSpan().SequenceEqual(issuer.RawSubject)) return CrlScope.OutOfScope;
        var ski = SubjectKeyId(issuer);
        if (crl.AuthorityKeyId.Length > 0 && ski.Length > 0 && !crl.AuthorityKeyId.AsSpan().SequenceEqual(ski)) return CrlScope.OutOfScope;
        if (issuer.KeyUsage != 0 && (issuer.KeyUsage & (1 << 6)) == 0) return CrlScope.OutOfScope;
        var scope = CrlScope.Complete;
        bool hasIdp = false;
        foreach (var e in crl.Extensions)
        {
            switch (e.Oid)
            {
                case OidAki:
                case OidCrlNumber:
                case OidFreshestCrl:
                case ValCert.OidAia:
                    break;
                case OidDeltaCrlIndicator:
                    scope = CrlScope.Partial;
                    break;
                case OidIssuingDistPoint:
                    hasIdp = true;
                    if (ParseIdp(e.Value) is not { } idp) return CrlScope.OutOfScope;
                    switch (IdpCovers(idp, cert))
                    {
                        case CrlScope.OutOfScope:
                            return CrlScope.OutOfScope;
                        case CrlScope.Partial:
                            scope = CrlScope.Partial;
                            break;
                    }
                    break;
                default:
                    if (e.Critical) return CrlScope.OutOfScope;
                    break;
            }
        }
        foreach (var rc in crl.Revoked)
        {
            foreach (var e in rc.Extensions)
            {
                switch (e.Oid)
                {
                    case OidEntryReasonCode:
                    case OidEntryInvalidityDate:
                        break;
                    case OidEntryCertIssuer:
                        return CrlScope.OutOfScope;
                    default:
                        if (e.Critical) return CrlScope.OutOfScope;
                        break;
                }
            }
        }
        if (!hasIdp && AllDpsReasonLimited(cert)) scope = CrlScope.Partial;
        return CrlSignedBy(crl, issuer) ? scope : CrlScope.OutOfScope;
    }

    /// <summary>
    /// Go validate.CRLRevokedIn — scope-той crl-ээс cert-ийн цуцлалт (цаг, CRLReason): Complete — жагсаалтын мөр; Partial —
    /// removeFromCRL (8)-аас бусад шалтгаантай мөр; OutOfScope — хэзээ ч.
    /// </summary>
    public static (GoTime Time, long Reason)? CrlRevokedIn(ValCrl crl, ValCert cert, CrlScope scope)
    {
        if (scope == CrlScope.OutOfScope) return null;
        var serial = cert.SerialValue;
        foreach (var e in crl.Revoked)
        {
            if (e.Serial != serial || (scope == CrlScope.Partial && e.Reason == ReasonRemoveFromCrl)) continue;
            return (e.Time, e.Reason);
        }
        return null;
    }

    /// <summary>CRLReason-ууд (RFC 5280 §5.3.1): TSA-ийн гэрчилгээ эдгээрээр genTime-аас ХОЙШ цуцлагдвал цагийн тэмдэг хүчинтэй хэвээр.</summary>
    public const long ReasonAffiliationChanged = 3;
    public const long ReasonSuperseded = 4;
    public const long ReasonCessationOfOperation = 5;
    private const long ReasonRemoveFromCrl = 8;

    /// <summary>Go benignReason — түлхүүр алдагдсаныг илэрхийлэхгүй шалтгаан (3, 4, 5); unspecified, keyCompromise г.м. — үгүй.</summary>
    public static bool BenignReason(long r) => r is ReasonAffiliationChanged or ReasonSuperseded or ReasonCessationOfOperation;

    /// <summary>
    /// Go validate.BenignTSARevocation — цуцлагдсан TSA-ийн гэрчилгээтэй цагийн тэмдэг итгэмжлэгдсэн хэвээр эсэх: цуцлалт
    /// genTime-аас хойш (тэнцүү биш) БА шалтгаан affiliationChanged / superseded / cessationOfOperation.
    /// </summary>
    public static bool BenignTsaRevocation(GoTime revokedAt, long reason, GoTime genTime) => GoTime.After(revokedAt, genTime) && BenignReason(reason);

    private const string OidCrlNumber = "2.5.29.20";
    private const string OidDeltaCrlIndicator = "2.5.29.27";
    private const string OidIssuingDistPoint = "2.5.29.28";
    private const string OidFreshestCrl = "2.5.29.46";
    private const string OidEntryReasonCode = "2.5.29.21";
    private const string OidEntryInvalidityDate = "2.5.29.24";
    private const string OidEntryCertIssuer = "2.5.29.29";
    private const string OidOcspNoCheck = "1.3.6.1.5.5.7.48.1.5";

    /// <summary>Задалсан IDP (RFC 5280 §5.2.5). DpName — distributionPoint [0]-ийн доторх DistributionPointName элемент бүхэлдээ (null — нэргүй).</summary>
    internal sealed record Idp(byte[]? DpName, bool UserOnly, bool CaOnly, bool AttrOnly, bool SomeReasons, bool Indirect);

    /// <summary>Go parseIDP; задрахгүй бол null.</summary>
    internal static Idp? ParseIdp(ReadOnlyMemory<byte> der)
    {
        try
        {
            var top = Asn1.ReadNode(der, 0);
            if (top.Tag != Asn1.Sequence || top.Raw.Length != der.Length) return null;
            var kids = Asn1.Children(top);
            int k = 0;
            byte[]? dpName = null;
            if (k < kids.Count && kids[k].Tag == 0xa0)
            {
                var dp = Asn1.Children(kids[k++]);
                if (dp.Count != 1 || (dp[0].Tag != 0xa0 && dp[0].Tag != 0xa1)) return null;
                dpName = dp[0].Raw.ToArray();
            }
            bool ok = true;
            bool ReadBool(int tag)
            {
                if (k >= kids.Count || kids[k].Tag != tag) return false;
                var v = kids[k++].Value.Span;
                if (v.Length != 1 || (v[0] != 0x00 && v[0] != 0xff)) ok = false;
                return v.Length == 1 && v[0] == 0xff;
            }
            bool userOnly = ReadBool(0x81);
            bool caOnly = ReadBool(0x82);
            bool someReasons = false;
            if (k < kids.Count && kids[k].Tag == 0x83)
            {
                someReasons = true;
                k++;
            }
            bool indirect = ReadBool(0x84);
            bool attrOnly = ReadBool(0x85);
            if (!ok || k != kids.Count || (userOnly && caOnly)) return null;
            return new Idp(dpName, userOnly, caOnly, attrOnly, someReasons, indirect);
        }
        catch (Exception e) when (IsParse(e))
        {
            return null;
        }
    }

    /// <summary>
    /// Go issuingDistPoint.covers (§6.3.3 b.2, d): indirect, attribute-only, user-only ба CA cert, CA-only ба CA биш cert →
    /// OutOfScope; distributionPoint нэр байвал cert-ийн CDP-ийн (cRLIssuer-гүй) аль нэг DP-тэй (DistributionPointName бүхэлдээ
    /// эсвэл fullName-ийн GeneralName-аар) таарах ёстой; onlySomeReasons эсвэл таарсан DP нь reasons-аар хязгаарлагдсан → Partial.
    /// </summary>
    internal static CrlScope IdpCovers(Idp idp, ValCert cert)
    {
        bool isCa = cert.BasicConstraintsValid && cert.IsCa;
        if (idp.Indirect || idp.AttrOnly || (idp.UserOnly && isCa) || (idp.CaOnly && !isCa)) return CrlScope.OutOfScope;
        var partial = idp.SomeReasons ? CrlScope.Partial : CrlScope.Complete;
        if (idp.DpName is null) return AllDpsReasonLimited(cert) ? CrlScope.Partial : partial;
        if (CertDps(cert) is not { } dps) return CrlScope.OutOfScope;
        var want = GeneralNames(idp.DpName);
        var best = CrlScope.OutOfScope;
        foreach (var (name, reasons) in dps)
        {
            bool match = name.AsSpan().SequenceEqual(idp.DpName);
            foreach (var g in GeneralNames(name) ?? new List<byte[]>())
            {
                foreach (var w in want ?? new List<byte[]>())
                    match = match || w.AsSpan().SequenceEqual(g);
            }
            if (!match) continue;
            if (reasons)
            {
                if (best != CrlScope.Complete) best = CrlScope.Partial;
            }
            else
            {
                best = CrlScope.Complete;
            }
        }
        return best == CrlScope.Complete ? partial : best;
    }

    /// <summary>
    /// Go certDPs — cert-ийн CRL Distribution Points-ийн нэртэй, cRLIssuer-гүй DP бүр (DistributionPointName элемент, reasons-аар
    /// хязгаарлагдсан эсэх). Өргөтгөл алга эсвэл задрахгүй бол null.
    /// </summary>
    internal static List<(byte[] Name, bool Reasons)>? CertDps(ValCert cert)
    {
        if (cert.Extension(ValCert.OidCrlDp) is not { } v) return null;
        try
        {
            var seq = Asn1.ReadNode(v, 0);
            if (seq.Tag != Asn1.Sequence) return null;
            var o = new List<(byte[], bool)>();
            foreach (var dpNode in Asn1.Children(seq))
            {
                if (dpNode.Tag != Asn1.Sequence) return null;
                var dp = Asn1.Children(dpNode);
                int k = 0;
                Asn1Node? dpName = null;
                if (k < dp.Count && dp[k].Tag == 0xa0) dpName = dp[k++];
                bool reasons = k < dp.Count && dp[k].Tag == 0x81;
                if (reasons) k++;
                // cRLIssuer [2] — өөр CRL олгогч (indirect): энэ DP-ийг тулгахгүй.
                if (dpName is null || (k < dp.Count && dp[k].Tag == 0xa2)) continue;
                if (dpName.Value.Length == 0) return null;
                o.Add((Asn1.ReadNode(dpName.Value, 0).Raw.ToArray(), reasons));
            }
            return o;
        }
        catch (Exception e) when (IsParse(e))
        {
            return null;
        }
    }

    /// <summary>Go allDPsReasonLimited — cert-ийн CDP-д нэртэй, cRLIssuer-гүй DP байгаа бөгөөд бүгд reasons-аар хязгаарлагдсан.</summary>
    internal static bool AllDpsReasonLimited(ValCert cert)
    {
        if (CertDps(cert) is not { Count: > 0 } dps) return false;
        foreach (var (_, reasons) in dps)
            if (!reasons) return false;
        return true;
    }

    /// <summary>Go generalNames — DistributionPointName нь fullName [0] бол GeneralName элемент бүр (DER); бусад / задрахгүй бол null.</summary>
    internal static List<byte[]>? GeneralNames(byte[] dpName)
    {
        try
        {
            var n = Asn1.ReadNode(dpName, 0);
            if (n.Tag != 0xa0) return null;
            var o = new List<byte[]>();
            foreach (var g in Asn1.Children(n)) o.Add(g.Raw.ToArray());
            return o;
        }
        catch (Exception e) when (IsParse(e))
        {
            return null;
        }
    }

    // ── OCSP ──

    /// <summary>x/crypto/ocsp CreateRequest (SHA-1 CertID) — TS ocspRequest.</summary>
    public static byte[] OcspRequest(ValCert c, ValCert issuer)
    {
        var keyHash = Asn1.Digest("SHA-1", issuer.PublicKey);
        var nameHash = Asn1.Digest("SHA-1", issuer.RawSubject);
        var certId = Asn1.Tlv(Asn1.Sequence,
            Asn1.Tlv(Asn1.Sequence, Asn1.OidTlv(ValCert.OidSha1), new byte[] { 0x05, 0x00 }),
            Asn1.Tlv(Asn1.OctetString, nameHash),
            Asn1.Tlv(Asn1.OctetString, keyHash),
            Asn1.Tlv(Asn1.Integer, c.Serial));
        return Asn1.Tlv(Asn1.Sequence, Asn1.Tlv(Asn1.Sequence, Asn1.Tlv(Asn1.Sequence, Asn1.Tlv(Asn1.Sequence, certId))));
    }

    /// <summary>
    /// x/crypto/ocsp ParseResponseForCert (TS parseOCSP): serial өгвөл тэр serial-ийн хариу, эс бөгөөс яг нэг хариу. issuer
    /// өгвөл гарын үсгийг шалгана. Алдаа бүр <see cref="ValOcspException"/> / задлалтын алдаа.
    /// </summary>
    public static ValOcspResp ParseOcsp(byte[] der, BigInteger? serial, ValCert? issuer)
    {
        var top = Asn1.Children(Asn1.Expect(Asn1.ParseOne(der), Asn1.Sequence, "OCSPResponse"));
        var stv = Asn1.Expect(Asn1.At(top, 0), Asn1.Enumerated, "status").Value.Span;
        if (stv.Length == 0 || stv[0] != 0) throw new ValOcspException("OCSP response status");
        var rb = Asn1.Children(Asn1.Expect(Asn1.At(Asn1.Children(Asn1.Expect(Asn1.At(top, 1), 0xa0, "responseBytes")), 0), Asn1.Sequence, "ResponseBytes"));
        if (Asn1.OidString(Asn1.Expect(Asn1.At(rb, 0), Asn1.Oid, "responseType")) != OidOcspBasic) throw new ValOcspException("bad OCSP response type");
        var basic = Asn1.Children(Asn1.Expect(Asn1.ParseOne(Asn1.Expect(Asn1.At(rb, 1), Asn1.OctetString, "response").Value), Asn1.Sequence, "BasicOCSPResponse"));
        var tbs = Asn1.Expect(Asn1.At(basic, 0), Asn1.Sequence, "tbsResponseData");
        var sigAlg = Asn1.Expect(Asn1.At(basic, 1), Asn1.Sequence, "sigAlg");
        var sigBitsN = Asn1.Expect(Asn1.At(basic, 2), Asn1.BitString, "signature").Value;
        var sigBits = sigBitsN.Length > 0 ? sigBitsN.Span[1..].ToArray() : Array.Empty<byte>();
        var tf = Asn1.Children(tbs);
        int i = 0;
        if (Asn1.At(tf, 0)?.Tag == 0xa0) i++;
        var rid = Asn1.At(tf, i++) ?? throw new ValOcspException("responder id");
        if (rid.Tag != 0xa1 && rid.Tag != 0xa2) throw new ValOcspException("invalid responder id tag");
        var producedAt = GoTime.FromPrecise(Asn1.ParsePreciseTime(Asn1.Expect(Asn1.At(tf, i++), Asn1.GeneralizedTime, "producedAt")));
        var responses = Asn1.Children(Asn1.Expect(Asn1.At(tf, i), Asn1.Sequence, "responses"));
        List<Asn1Node>? single = null;
        if (serial is { } sn)
        {
            if (responses.Count == 0) throw new ValOcspException("OCSP response contains bad number of responses");
            foreach (var r in responses)
            {
                var fr = Asn1.Children(r);
                var cidr = Asn1.Children(Asn1.At(fr, 0) ?? throw new ValOcspException("CertID"));
                if (Asn1.IntValue(Asn1.Expect(Asn1.At(cidr, 3), Asn1.Integer, "serial").Value.Span) == sn)
                {
                    single = fr;
                    break;
                }
            }
            if (single is null) throw new ValOcspException("no response matching the supplied certificate");
        }
        else
        {
            if (responses.Count != 1) throw new ValOcspException("OCSP response contains bad number of responses");
            single = Asn1.Children(responses[0]);
        }
        ValCert? certificate = null;
        if (Asn1.At(basic, 3)?.Tag == 0xa0)
        {
            var certs = Asn1.Children(Asn1.Expect(Asn1.At(Asn1.Children(basic[3]), 0), Asn1.Sequence, "certs"));
            if (certs.Count > 0) certificate = ValCert.Parse(certs[0].Raw);
        }
        if (certificate is not null)
        {
            if (!certificate.Verify(sigAlg, tbs.Raw.Span, sigBits)) throw new ValOcspException("bad signature on embedded certificate");
            if (issuer is not null && !issuer.Verify(certificate.SigAlg, certificate.Tbs, certificate.Signature)) throw new ValOcspException("bad OCSP signature");
        }
        else if (issuer is not null && !issuer.Verify(sigAlg, tbs.Raw.Span, sigBits))
        {
            throw new ValOcspException("bad OCSP signature");
        }
        var cid = Asn1.Children(Asn1.At(single, 0) ?? throw new ValOcspException("CertID"));
        var hashAlg = Asn1.OidString(Asn1.Children(Asn1.At(cid, 0) ?? throw new ValOcspException("hash"))[0]);
        if (!OcspHashes.ContainsKey(hashAlg)) throw new ValOcspException("unsupported issuer hash algorithm");
        var st = Asn1.At(single, 1) ?? throw new ValOcspException("OCSP certStatus");
        string status = st.Tag switch
        {
            0x80 => "good",
            0xa1 => "revoked",
            0x82 => "unknown",
            _ => throw new ValOcspException("OCSP certStatus"),
        };
        PreciseTime? revokedAt = null;
        long reason = 0;
        if (status == "revoked")
        {
            var ri = Asn1.Children(st);
            revokedAt = Asn1.ParsePreciseTime(Asn1.Expect(Asn1.At(ri, 0), Asn1.GeneralizedTime, "revocationTime"));
            // revocationReason [0] EXPLICIT CRLReason OPTIONAL (x/crypto/ocsp revokedInfo.Reason).
            if (Asn1.At(ri, 1)?.Tag == 0xa0) reason = ReadEnum(ri[1].Value);
        }
        var thisUpdate = Asn1.ParsePreciseTime(Asn1.Expect(Asn1.At(single, 2), Asn1.GeneralizedTime, "thisUpdate"));
        PreciseTime? nextUpdate = null;
        for (int k = 3; k < single.Count; k++)
        {
            var x = single[k];
            if (x.Tag == 0xa0) nextUpdate = Asn1.ParsePreciseTime(Asn1.Children(x)[0]);
            if (x.Tag == 0xa1)
            {
                foreach (var ext in Asn1.Children(Asn1.Children(x)[0]))
                {
                    var e = Asn1.Children(ext);
                    var b = Asn1.At(e, 1);
                    if (b?.Tag == Asn1.Boolean && b.Value.Length > 0 && b.Value.Span[0] != 0) throw new ValOcspException("unsupported critical extension");
                }
            }
        }
        return new ValOcspResp
        {
            Status = status,
            Serial = Asn1.IntValue(Asn1.Expect(Asn1.At(cid, 3), Asn1.Integer, "serial").Value.Span),
            ThisUpdate = thisUpdate,
            NextUpdate = nextUpdate,
            RevokedAt = revokedAt,
            Reason = reason,
            ProducedAt = producedAt,
            Certificate = certificate,
        };
    }

    /// <summary>
    /// TS parseOCSPFrom — RFC 6960 §4.2.2.2: олгогч өөрөө зурж өөрийн гэрчилгээг шигтгэсэн хариуг олгогчийн түлхүүрээр шалгана.
    /// </summary>
    public static ValOcspResp ParseOcspFrom(byte[] der, BigInteger? serial, ValCert issuer)
    {
        try
        {
            return ParseOcsp(der, serial, issuer);
        }
        catch (Exception e) when (IsParse(e))
        {
            ValOcspResp alt;
            try
            {
                alt = ParseOcsp(der, serial, null);
            }
            catch (Exception e2) when (IsParse(e2))
            {
                throw;
            }
            if (alt.Certificate is not null && ValCert.SameCertKey(alt.Certificate, issuer) && OcspSignedBy(der, issuer)) return alt;
            throw;
        }
    }

    /// <summary>BasicOCSPResponse-ийн гарын үсэг k-ийн түлхүүрээр.</summary>
    private static bool OcspSignedBy(byte[] der, ValCert k)
    {
        try
        {
            var top = Asn1.Children(Asn1.ParseOne(der));
            var rb = Asn1.Children(Asn1.Children(top[1])[0]);
            var basic = Asn1.Children(Asn1.ParseOne(rb[1].Value));
            var bits = basic[2].Value;
            return bits.Length > 0 && k.Verify(basic[1], basic[0].Raw.Span, bits.Span[1..]);
        }
        catch (Exception e) when (IsParse(e))
        {
            return false;
        }
    }

    /// <summary>Go validate.OCSPResponderOK (<see cref="ResponderOk(ValCert?, GoTime, ValCert)"/>).</summary>
    public static bool ResponderOk(ValOcspResp resp, ValCert issuer) => ResponderOk(resp.Certificate, resp.ProducedAt, issuer);

    /// <summary>
    /// Go validate.OCSPResponderOK — RFC 6960 §4.2.2.2: хариуг олгогч өөрөө зурсан (rc алга, эсвэл олгогч / ижил subject +
    /// түлхүүртэй дахин олгосон хувь), эсвэл олгогчийн delegated responder: rc.Issuer = issuer.Subject, гарын үсэг issuer-ийн
    /// түлхүүрээр (CheckSignatureFrom), id-kp-OCSPSigning EKU, id-pkix-ocsp-nocheck өргөтгөл, producedAt нь rc-ийн
    /// NotBefore…NotAfter дотор.
    /// </summary>
    public static bool ResponderOk(ValCert? rc, GoTime producedAt, ValCert issuer)
    {
        if (rc is null || ValCert.SameCertKey(rc, issuer)) return true;
        if (!rc.RawIssuer.AsSpan().SequenceEqual(issuer.RawSubject) || !rc.CheckSignatureFrom(issuer) ||
            !rc.ExtKeyUsage.Contains(ValCert.OidKpOcspSigning) || rc.Extension(OidOcspNoCheck) is null)
            return false;
        return !producedAt.IsZero && !GoTime.Before(producedAt, GoTime.FromPrecise(rc.NotBefore)) && !GoTime.After(producedAt, GoTime.FromPrecise(rc.NotAfter));
    }
}
