using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace GeregeSystems.EidMongolia.Qr;

// Core-ийн «Миний QR». Нийтийн төрлүүд (нэр, namespace, гишүүд) GeregeSystems.EidMongolia.Pades 0.16.0-ийнхтэй ЯГ ижил —
// 0.17.0-оос Pades эдгээрийг [TypeForwardedTo]-оор энд дамжуулна (Pades Properties/TypeForwards.cs; CI compat job). Нийтийн
// гишүүн өөрчлөх / хасах нь Pades 0.16.0-ийн хэрэглэгчдийг эвдэнэ.
// Дүрэм бүр Go reference-ийн verifyQR (qr.go) / qrChain (validator.go)-тэй ижил шийдвэр, ижил кодтой: JSON — QrJson (Go
// encoding/json-ийн семантик), гинж — GoChains (Go crypto/x509 Verify-ийн замын угсралт), цуцлалт — OcspRevocationChecker
// (Go/TS дүрэм: OCSP unknown → revoked, thisUpdate ≤ 48 ц).

/// <summary>
/// «Миний QR» (гэрээ <c>myqr-2026-10-26</c>): иргэн апп дээрээ <c>EIDMN-QR1:&lt;token&gt;</c> харуулна → RP
/// <see cref="EidQrClient.StartAsync"/> (<c>POST /authentication/qr</c>) → иргэн PIN2-оор зөвшөөрнө → иргэний өөрийн
/// QUALIFIED SIGN түлхүүрээр зурсан PS256 JWS (<c>x5c</c>) ирнэ → <see cref="VerifyAsync"/> (гэрээний §6.1, 13 алхам)
/// нь «Миний мэдээлэл»-ийг (апп дээр хадгалсан яг тэр dict, payload-ийн дарааллаар) буцаана. RP-д зөвхөн
/// <c>QR_PRESENT</c> эрх. Go / TS SDK-тэй ижил дүрэм (testdata/myqr_vectors.json).
/// </summary>
public static class EidQr
{
    /// <summary>Иргэний аппын QR-ийн угтвар: <c>EIDMN-QR1:&lt;token&gt;</c>.</summary>
    public const string Prefix = "EIDMN-QR1:";

    /// <summary>Presentation JWS-ийн хүлээгдэх <c>iss</c>.</summary>
    public const string DefaultIssuer = "https://ca.eidmongolia.mn";

    /// <summary>eID Mongolia Issuing CA (04)-ийн Subject Key Identifier — <see cref="QrTrust.AllowedIssuerSkis"/>-ийн анхдагч.</summary>
    public const string CitizenIssuingCaSki = "b8a37f2c64ad677912db7d9e34f246358a2fb909";

    /// <summary>JWS-ийн <c>typ</c>.</summary>
    public const string JwsType = "eidmn-myqr+jwt";

    internal const int MaxJws = 524288;
    internal const int MaxFields = 128;
    internal const int MaxKeyChars = 64;
    internal const int MaxValueBytes = 2048;
    internal const int MaxPhotoBytes = 153600;
    internal const long MaxAgeSeconds = 300;
    internal const long SkewSeconds = 60;
    internal const int MinRsaBits = 2048;

    /// <summary>Go time: 0001-01-01-ээс Unix epoch хүртэлх секунд (<c>unixToInternal</c>).</summary>
    private const long UnixToInternal = 62135596800L;

    /// <summary>Go crypto/x509 <c>maxChainSignatureChecks</c>.</summary>
    private const int MaxSignatureChecks = 100;

    private const string OidSubjectAltName = "2.5.29.17";

    /// <summary>OID 0.4.0.1862.1.1 (QcCompliance)-ийн DER агуулга.</summary>
    private static readonly byte[] QcComplianceOid = { 0x04, 0x00, 0x8e, 0x46, 0x01, 0x01 };

    private static readonly Lazy<ParsedCert> NationalRoot = new(() => ParsedCert.ParsePem(EidTrust.NationalRootCaPem).Single());

    /// <summary>Анхдагч цуцлалт (<see cref="QrTrust.Revocation"/> null): хуваалцсан, «good»-ийг кэшлэдэг шалгагч.</summary>
    private static readonly Lazy<OcspRevocationChecker> DefaultOcsp = new(() => new OcspRevocationChecker());

    // \z, not $: .NET "$" also matches before a final "\n".
    private static readonly Regex TokenRe = new(@"^[A-Za-z0-9_-]{43}\z", RegexOptions.CultureInvariant);
    private static readonly Regex SegRe = new(@"^[A-Za-z0-9_-]+\z", RegexOptions.CultureInvariant);
    private static readonly Regex SourceRe = new(@"^[a-z0-9_-]{1,32}\z", RegexOptions.CultureInvariant);
    private static readonly char[] AsciiWs = { ' ', '\t', '\n', '\r', '\f', '\v' };

    /// <summary>
    /// Скан хийсэн мөр: ASCII зай тайрч, <c>EIDMN-QR1:</c> угтвар + 43 тэмдэгт base64url токен. Бусад бол
    /// <see cref="EidQrException"/> <c>QR_FORMAT_INVALID</c>.
    /// </summary>
    public static (string Token, string Qr) Parse(string? scanned)
    {
        var s = (scanned ?? "").Trim(AsciiWs);
        if (!s.StartsWith(Prefix, StringComparison.Ordinal) || !TokenRe.IsMatch(s.Substring(Prefix.Length)))
        {
            throw new EidQrException(EidQrErrorCodes.FormatInvalid, "eID «Миний QR» биш");
        }
        return (s.Substring(Prefix.Length), s);
    }

    /// <summary>
    /// Presentation JWS-ийг гэрээний §6.1-ээр шалгана (эхний алдаа дээр зогсож <see cref="EidQrException"/> §6.2-ийн
    /// кодтой). Сүлжээ зөвхөн цуцлалтын шалгалтад (анхдагч — гэрчилгээний AIA-ийн OCSP). Хүлээн авсан байтаар шалгана —
    /// дахин сериалчлахгүй.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// <paramref name="trust"/>-ийн гэрчилгээ задарсангүй, сул RSA түлхүүртэй (&lt; 2048 бит / буруу exponent), эсвэл
    /// AllowedIssuerSkis hex биш (Go <c>NewValidator</c> — JWS-ийг шалгахаас өмнө).
    /// </exception>
    public static async Task<QrResult> VerifyAsync(string jws, QrExpect expect, QrTrust? trust = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(expect);
        trust ??= new QrTrust();
        // Итгэл эхэлж (Go NewValidator): тохиргооны алдаа JWS-ээс үл хамааран ArgumentException.
        var pool = TrustPool.Of(trust);
        var now = expect.Now ?? DateTimeOffset.UtcNow;

        // 1. Бүтэц.
        if (string.IsNullOrEmpty(jws) || jws.Length > MaxJws)
        {
            throw Err(EidQrErrorCodes.JwsMalformed, "JWS хоосон эсвэл хэт урт");
        }
        var seg = jws.Split('.');
        if (seg.Length != 3 || !seg.All(x => SegRe.IsMatch(x)))
        {
            throw Err(EidQrErrorCodes.JwsMalformed, "compact JWS биш");
        }

        // 2–3. Header + x5c (Go parseQRHeader; DER-ийг SDK-ийн задлагчаар — Go x509.ParseCertificate-ийн хатуу дүрэм).
        var (leafP, interP) = ParseHeader(seg[0]);

        // 4. Гинж + навчны профайл (Go qrChain).
        var issuerP = CheckChain(leafP, interP, pool, now);
        X509Certificate2 leaf, issuer;
        try
        {
            leaf = leafP.ToX509();
        }
        catch (CryptographicException)
        {
            throw Err(EidQrErrorCodes.HeaderInvalid, "x5c гэрчилгээ биш");
        }
        try
        {
            issuer = issuerP.ToX509();
        }
        catch (CryptographicException)
        {
            leaf.Dispose();
            throw Err(EidQrErrorCodes.HeaderInvalid, "x5c гэрчилгээ биш");
        }

        try
        {
            // 5. Цуцлалт (Go qrRevocation): revoked → QR_CERT_REVOKED; unknown / алдаа → hard-fail бол QR_REVOCATION_UNKNOWN.
            string status;
            try
            {
                status = trust.Revocation is { } rev
                    ? await rev(leaf, issuer).ConfigureAwait(false)
                    : await DefaultRevocationAsync(leaf, issuer, ct).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                status = "unknown";
            }
            if (status == "revoked")
            {
                throw Err(EidQrErrorCodes.CertRevoked, "гэрчилгээ цуцлагдсан (serial " + leafP.SerialHex() + ")");
            }
            if (status != "good" && !trust.RevocationSoftFail)
            {
                throw Err(EidQrErrorCodes.RevocationUnknown, "цуцлалтын төлөв тодорхойгүй (serial " + leafP.SerialHex() + ")");
            }

            // 6. Гарын үсэг: RSASSA-PSS SHA-256, MGF1-SHA-256, salt 32 (.NET PSS = hLen) — ирсэн ASCII байт дээр.
            var signingInput = Encoding.ASCII.GetBytes(seg[0] + "." + seg[1]);
            var sig = B64UrlOrNull(seg[2]);
            using (var rsa = leafP.CreateRsa())
            {
                bool ok;
                try
                {
                    ok = sig is not null && rsa.VerifyData(signingInput, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                }
                catch (CryptographicException)
                {
                    ok = false;
                }
                if (!ok)
                {
                    throw Err(EidQrErrorCodes.SignatureInvalid, "гарын үсэг таарсангүй");
                }
            }

            // 7–12. Payload (Go parseQRPayload).
            var pb = B64UrlOrNull(seg[1]);
            var ps = pb is null ? null : QrJson.Utf8(pb);
            if (pb is null || ps is null)
            {
                throw Err(EidQrErrorCodes.JwsMalformed, "payload base64url / UTF-8 биш");
            }
            var members = QrJson.Members(ps) ?? throw Err(EidQrErrorCodes.JwsMalformed, "payload JSON объект биш");
            var subject = leafP.Subject;
            var etsi = subject.SerialNumber;
            var (iat, data, source, photo) = CheckClaims(members, expect, etsi, now);
            // Хатуу JSON: хос үүсгээгүй surrogate escape хаана ч үгүй — уншсан claim-ууд аль хэдийн татгалзсан (CLAIMS / DATA);
            // энэ нь үл мэдэх claim-ийг барина — Claims-ийн GetString / JsonProperty.Name хэзээ ч throw хийхгүй.
            if (QrJson.LoneSurrogate(ps))
            {
                throw Err(EidQrErrorCodes.JwsMalformed, "payload-д хос үүсгээгүй surrogate escape");
            }
            // Claims (нийтийн JsonElement): шалгасан байтыг (гүн ≤ 64 = анхдагч MaxDepth) System.Text.Json-оор.
            JsonElement claims;
            try
            {
                using var doc = JsonDocument.Parse(pb);
                claims = doc.RootElement.Clone();
            }
            catch (JsonException)
            {
                throw Err(EidQrErrorCodes.JwsMalformed, "payload JSON объект биш");
            }

            // 13. Нэрс Go ParseSubject-ийнх (GN/SN эхнийх; SERIALNUMBER/CN давхардсаныг CheckChain татгалзсан).
            var signer = new QrSigner(leaf, etsi, Opt(subject.GivenName), Opt(subject.Surname), Opt(subject.CommonName));
            var sha = Convert.ToHexString(SHA256.HashData(signingInput)).ToLowerInvariant();
            return new QrResult(jws, claims, data, source, photo, signer, DateTimeOffset.FromUnixTimeSeconds(iat), sha);
        }
        catch
        {
            leaf.Dispose();
            throw;
        }
        finally
        {
            // Олгогчийг зөвхөн цуцлалтын шалгалтад хэрэглэнэ (QrSigner-т орохгүй).
            issuer.Dispose();
        }
    }

    internal static EidQrException Err(string code, string reason) => new(code, reason);

    private static string? Opt(string v) => v.Length > 0 ? v : null;

    /// <summary>Go <c>parseQRHeader</c>: яг {alg: PS256, typ, x5c: [2 хатуу стандарт base64 DER гэрчилгээ]}.</summary>
    private static (ParsedCert Leaf, ParsedCert Inter) ParseHeader(string seg0)
    {
        EidQrException Bad(string r) => Err(EidQrErrorCodes.HeaderInvalid, r);
        var hb = B64UrlOrNull(seg0);
        var hs = hb is null ? null : QrJson.Utf8(hb);
        if (hs is null)
        {
            throw Bad("header base64url / UTF-8 биш");
        }
        var members = QrJson.Members(hs) ?? throw Bad("header JSON объект биш (эсвэл түлхүүр давхардсан)");
        if (members.Count != 3)
        {
            throw Bad("header-ийн гишүүд яг alg, typ, x5c биш");
        }
        var h = QrJson.Map(members);
        if (QrJson.Str(h.GetValueOrDefault("alg")) != "PS256")
        {
            throw Bad("alg PS256 биш");
        }
        if (QrJson.Str(h.GetValueOrDefault("typ")) != JwsType)
        {
            throw Bad("typ " + JwsType + " биш");
        }
        var x5c = QrJson.Elements(h.GetValueOrDefault("x5c"));
        if (x5c is null || x5c.Count != 2)
        {
            throw Bad("x5c 2 элементтэй массив биш");
        }
        var certs = new ParsedCert[2];
        for (var i = 0; i < 2; i++)
        {
            if (QrJson.Str(x5c[i]) is not { Length: > 0 } s)
            {
                throw Bad("x5c элемент хоосон эсвэл тэмдэгт мөр биш");
            }
            var der = StdB64OrNull(s) ?? throw Bad("x5c стандарт base64 биш");
            try
            {
                certs[i] = ParsedCert.Parse(der);
            }
            catch (FormatException)
            {
                throw Bad("x5c гэрчилгээ биш");
            }
        }
        return (certs[0], certs[1]);
    }

    /// <summary>
    /// Шийдсэн итгэл (Go <c>NewValidator</c>): anchors (null/хоосон = үндэсний root 01), intermediates (null = 02–04),
    /// issuer allowlist (null/хоосон = 04). Сул RSA түлхүүртэй гэрчилгээ эсвэл hex биш SKI → <see cref="ArgumentException"/>.
    /// </summary>
    private sealed record TrustPool(IReadOnlyList<ParsedCert> Anchors, IReadOnlyList<ParsedCert> Intermediates, HashSet<string> Allowed)
    {
        public static TrustPool Of(QrTrust t)
        {
            var anchors = t.Anchors is { Count: > 0 } a ? Certs(a, nameof(QrTrust.Anchors)) : new List<ParsedCert> { NationalRoot.Value };
            var inter = t.Intermediates is { } ti ? Certs(ti, nameof(QrTrust.Intermediates)) : EidTrust.CitizenIntermediates;
            var allowed = new HashSet<string>(StringComparer.Ordinal);
            IReadOnlyList<string> skis = t.AllowedIssuerSkis is { Count: > 0 } given ? given : new[] { CitizenIssuingCaSki };
            foreach (var s in skis)
            {
                // Go: TrimSpace → ":" хасах → жижиг үсэг; hex биш бол тохиргооны алдаа.
                var k = (s ?? "").Trim().Replace(":", "", StringComparison.Ordinal).ToLowerInvariant();
                if (!IsHex(k))
                {
                    throw new ArgumentException("eid: QrTrust.AllowedIssuerSkis: \"" + s + "\" hex key identifier биш", "trust");
                }
                allowed.Add(k);
            }
            return new TrustPool(anchors, inter, allowed);
        }

        private static List<ParsedCert> Certs(IReadOnlyList<X509Certificate2> list, string field)
        {
            var result = new List<ParsedCert>();
            foreach (var c in list)
            {
                ParsedCert p;
                try
                {
                    p = ParsedCert.Parse(c.RawData);
                }
                catch (FormatException e)
                {
                    throw new ArgumentException("eid: QrTrust-ийн гэрчилгээ задарсангүй: " + e.Message, "trust", e);
                }
                if (p.WeakKey)
                {
                    throw new ArgumentException("eid: QrTrust." + field + ": RSA түлхүүр сул (< " + ParsedCert.MinRsaBits +
                        " бит эсвэл буруу exponent; serial " + p.SerialHex() + ")", "trust");
                }
                result.Add(p);
            }
            return result;
        }

        private static bool IsHex(string s)
        {
            if (s.Length == 0 || s.Length % 2 != 0)
            {
                return false;
            }
            foreach (var c in s)
            {
                if (!char.IsAsciiHexDigit(c))
                {
                    return false;
                }
            }
            return true;
        }
    }

    /// <summary>
    /// §6.1 алхам 4, Go <c>qrChain</c>-ийн дүрэм бүр: навч CA биш, RSA ≥ 2048 (exponent сондгой ≥ 3), subject-д SERIALNUMBER /
    /// CN нэгээс илүүгүй, x5c[1]-ийн RSA түлхүүр сул биш, хугацаа ± 60 с, KeyUsage contentCommitment, түвшин ≥ QUALIFIED
    /// (qcStatements); дараа нь навч → (x5c[1] ∪ intermediates) → anchors-ийн БҮХ гинжийг Go crypto/x509 Verify шиг
    /// (<see cref="GoChains"/>), name constraints / үл таних critical extension-тэй CA-тай гинжийг хасаад, шууд issuer-ийн
    /// түлхүүрийн танигч allowlist-д байх эхний гинжийн issuer-ийг буцаана.
    /// </summary>
    private static ParsedCert CheckChain(ParsedCert leaf, ParsedCert extra, TrustPool pool, DateTimeOffset now)
    {
        EidQrException Bad(string r) => Err(EidQrErrorCodes.ChainInvalid, r);
        if (leaf.IsCa)
        {
            throw Bad("навч CA гэрчилгээ");
        }
        if (leaf.KeyKind != KeyKind.Rsa || leaf.WeakKey)
        {
            throw Bad("RSA ≥ 2048 бит түлхүүр биш (эсвэл exponent буруу)");
        }
        if (leaf.DuplicateSubjectIdentity)
        {
            throw Bad("гэрчилгээний subject-д SERIALNUMBER эсвэл CN давхардсан");
        }
        if (extra.WeakKey)
        {
            throw Bad("x5c[1]-ийн RSA түлхүүр сул (serial " + extra.SerialHex() + ")");
        }
        var skew = TimeSpan.FromSeconds(SkewSeconds);
        if (now + skew < leaf.NotBefore || now - skew > leaf.NotAfter)
        {
            throw Bad("гэрчилгээ хүчинтэй хугацаанд биш (serial " + leaf.SerialHex() + ")");
        }
        if ((leaf.KeyUsage & ParsedCert.KuContentCommitment) == 0)
        {
            throw Bad("KeyUsage-д contentCommitment алга");
        }
        if (!Qualified(leaf))
        {
            throw Bad("гэрчилгээ QUALIFIED биш (qcStatements алга, QcCompliance-гүй эсвэл буруу)");
        }
        // Гинжийн цаг: now-г навчны хүчинтэй хугацаанд хавчина (Go chainTime) — CA-д clock skew байхгүй.
        var at = now < leaf.NotBefore ? leaf.NotBefore : now > leaf.NotAfter ? leaf.NotAfter : now;
        var inter = new List<ParsedCert> { extra };
        inter.AddRange(pool.Intermediates);
        var chains = GoChains(leaf, pool.Anchors, inter, at);
        if (chains.Count == 0)
        {
            throw Bad("гинж итгэмжлэгдсэн root хүрэхгүй");
        }
        if (ResponseValidator.HasUnhandledCritical(leaf))
        {
            throw Bad("гэрчилгээнд үл таних critical extension");
        }
        // Fail-closed (Go caFailClosed): name constraints / үл таних critical extension-тэй CA (anchor ч)-тай гинжийг хасна;
        // issuer allowlist-ийг үлдсэн гинжээр — олдсон issuer-ийн SKI (алга бол арга 1), навчны AKI-д хэзээ ч итгэхгүй.
        var any = false;
        foreach (var ch in chains)
        {
            if (ch.Skip(1).Any(ca => ca.Extension(ParsedCert.OidNameConstraints) is not null || ResponseValidator.HasUnhandledCritical(ca)))
            {
                continue;
            }
            any = true;
            if (ch.Count >= 2 && pool.Allowed.Contains(Convert.ToHexString(ResponseValidator.IssuerKeyId(ch[1])).ToLowerInvariant()))
            {
                return ch[1];
            }
        }
        throw Bad(any ? "олгогч CA зөвшөөрөгдөөгүй (AllowedIssuerSkis)" : "гинж бүрд name constraints эсвэл үл таних critical extension-тэй CA");
    }

    /// <summary>
    /// Go crypto/x509 <c>Certificate.Verify</c> (<c>KeyUsages: [Any]</c>): навч → … → anchor-ийн бүх гинж <paramref name="at"/>
    /// мөчид, гүнээр, алхам бүрд anchors эхэлж дараа нь intermediates, эцэг нэр дэвшигчид Go <c>findPotentialParents</c>-ийн
    /// дарааллаар (AKI = SKI, дараа нь нэг нь алга, дараа нь зөрсөн — зөрсөн AKI эцгийг хасахгүй). Эцэг: хүүхдийн issuer нэр
    /// байт-ижил, Go <c>CheckSignatureFrom</c> (v3 бол basicConstraints, cA, keyUsage-д бит байвал keyCertSign, SHA-2 RSA /
    /// RSASSA-PSS / ECDSA гарын үсэг), Go <c>isValid</c> (хугацаа <paramref name="at"/>-д skew-гүй, завсрын нь CA,
    /// pathLenConstraint), гинжинд давтагдахгүй (Go <c>alreadyInChain</c>: ижил subject, түлхүүр, subjectAltName). Навч өөрөө
    /// anchor бол [навч].
    /// </summary>
    internal static List<List<ParsedCert>> GoChains(ParsedCert leaf, IReadOnlyList<ParsedCert> anchors, IReadOnlyList<ParsedCert> intermediates,
        DateTimeOffset at)
    {
        var roots = Distinct(anchors);
        var inters = Distinct(intermediates);
        var result = new List<List<ParsedCert>>();
        if (roots.Any(r => r.Raw.AsSpan().SequenceEqual(leaf.Raw)))
        {
            result.Add(new List<ParsedCert> { leaf });
            return result;
        }
        var checks = 0;
        Build(new List<ParsedCert> { leaf });
        return result;

        void Build(List<ParsedCert> chain)
        {
            var child = chain[^1];
            for (var pass = 0; pass < 2; pass++)
            {
                var root = pass == 0;
                foreach (var cand in PotentialParents(root ? roots : inters, child))
                {
                    if (AlreadyInChain(cand, chain))
                    {
                        continue;
                    }
                    if (++checks > MaxSignatureChecks)
                    {
                        return;
                    }
                    if (!CheckSignatureFrom(child, cand) || at < cand.NotBefore || at > cand.NotAfter || (!root && !cand.IsCa))
                    {
                        continue;
                    }
                    if (cand.Extension(ParsedCert.OidBasicConstraints) is not null && cand.PathLen is { } pathLen && chain.Count - 1 > pathLen)
                    {
                        continue;
                    }
                    var next = new List<ParsedCert>(chain) { cand };
                    if (root)
                    {
                        result.Add(next);
                    }
                    else
                    {
                        Build(next);
                    }
                }
            }
        }
    }

    /// <summary>Go <c>CertPool.AddCert</c>: DER-ээр ялгаатай гэрчилгээ бүр нэг удаа, эхнийх нь үлдэнэ.</summary>
    private static List<ParsedCert> Distinct(IReadOnlyList<ParsedCert> list)
    {
        var result = new List<ParsedCert>();
        foreach (var c in list)
        {
            if (!result.Any(x => x.Raw.AsSpan().SequenceEqual(c.Raw)))
            {
                result.Add(c);
            }
        }
        return result;
    }

    private static List<ParsedCert> PotentialParents(List<ParsedCert> pool, ParsedCert child)
    {
        var aki = child.AuthorityKeyId ?? Array.Empty<byte>();
        var match = new List<ParsedCert>();
        var one = new List<ParsedCert>();
        var mismatch = new List<ParsedCert>();
        foreach (var p in pool)
        {
            if (!p.RawSubject.AsSpan().SequenceEqual(child.RawIssuer))
            {
                continue;
            }
            var ski = p.SubjectKeyId ?? Array.Empty<byte>();
            if (ski.AsSpan().SequenceEqual(aki))
            {
                match.Add(p);
            }
            else if (ski.Length == 0 || aki.Length == 0)
            {
                one.Add(p);
            }
            else
            {
                mismatch.Add(p);
            }
        }
        match.AddRange(one);
        match.AddRange(mismatch);
        return match;
    }

    private static bool AlreadyInChain(ParsedCert cand, List<ParsedCert> chain)
    {
        var san = cand.Extension(OidSubjectAltName)?.Value;
        foreach (var c in chain)
        {
            if (!cand.RawSubject.AsSpan().SequenceEqual(c.RawSubject) || !cand.Spki.AsSpan().SequenceEqual(c.Spki))
            {
                continue;
            }
            var other = c.Extension(OidSubjectAltName)?.Value;
            if (san is null && other is null)
            {
                return true;
            }
            if (san is null || other is null)
            {
                return false;
            }
            if (san.AsSpan().SequenceEqual(other))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Go <c>CheckSignatureFrom</c>: v3 эцэг basicConstraints-тэй байх ёстой, basicConstraints байвал cA; keyUsage-ийн эхний
    /// 9 битийн аль нэг нь байвал keyCertSign заавал (Go <c>KeyUsage != 0</c>); гарын үсэг SHA-1 / MD5-гүй.
    /// </summary>
    private static bool CheckSignatureFrom(ParsedCert child, ParsedCert parent)
    {
        var bc = parent.Extension(ParsedCert.OidBasicConstraints) is not null;
        if ((parent.Version == 3 && !bc) || (bc && !parent.IsCa))
        {
            return false;
        }
        if (KeyUsageBits(parent) && (parent.KeyUsage & ParsedCert.KuKeyCertSign) == 0)
        {
            return false;
        }
        return parent.Verifies(child.SignatureAlgorithm, child.Tbs, child.Signature, allowSha1: false);
    }

    /// <summary>keyUsage extension-ий 0–8 битийн аль нэг нь тавигдсан (Go-ийн задалсан <c>KeyUsage</c> ≠ 0).</summary>
    private static bool KeyUsageBits(ParsedCert c)
    {
        if (c.Extension(ParsedCert.OidKeyUsage) is not { } ku)
        {
            return false;
        }
        var v = ku.Value;
        // BIT STRING: 03 len unused b0 b1 … (Apply аль хэдийн DER-ээр задалсан).
        if (v.Length < 3 || v[0] != 0x03)
        {
            return false;
        }
        var bits = v.AsSpan(3);
        return (bits.Length > 0 && bits[0] != 0) || (bits.Length > 1 && (bits[1] & 0x80) != 0);
    }

    /// <summary>
    /// Go <c>CertificateLevelOf(leaf, RAW_DIGEST_SIGNATURE)</c> ≥ QUALIFIED: qcStatements байгаа, утга нь DER SEQUENCE (дараа нь
    /// юу ч үгүй), элемент бүрийн tag-ийн дугаар 16 (Go class / constructed битийг шалгахгүй), бүр OBJECT IDENTIFIER-ээр эхэлнэ
    /// (Go encoding/asn1: tag, урт минимал, дэд танигч ≤ 2^31 − 1 минимал; OID-ийн дараах байтыг үл тооно), нэг нь QcCompliance.
    /// Алга → ADVANCED (false); буруу → false (Go: алдаа).
    /// </summary>
    internal static bool Qualified(ParsedCert c)
    {
        if (c.Extension(ParsedCert.OidQcStatements) is not { } qc)
        {
            return false;
        }
        var v = qc.Value;
        if (Asn1(v, 0, v.Length) is not { } seq || seq.Class != 0 || !seq.Constructed || seq.Tag != 16 || seq.End != v.Length)
        {
            return false;
        }
        var compliance = false;
        var p = seq.Start;
        while (p < seq.End)
        {
            if (Asn1(v, p, seq.End) is not { } st || st.Tag != 16)
            {
                return false;
            }
            if (Asn1(v, st.Start, st.End) is not { } oid || oid.Class != 0 || oid.Constructed || oid.Tag != 6 || !OidContent(v, oid.Start, oid.End))
            {
                return false;
            }
            compliance |= v.AsSpan(oid.Start, oid.End - oid.Start).SequenceEqual(QcComplianceOid);
            p = st.End;
        }
        return compliance;
    }

    private readonly record struct Tlv(int Class, bool Constructed, int Tag, int Start, int End);

    /// <summary>Go encoding/asn1 <c>parseTagAndLength</c> b[off, lim)-д; null = таслагдсан, tag / урт минимал биш, indefinite.</summary>
    private static Tlv? Asn1(byte[] b, int off, int lim)
    {
        if (off >= lim)
        {
            return null;
        }
        var b0 = b[off++];
        var tag = b0 & 0x1f;
        if (tag == 0x1f)
        {
            if (Base128(b, off, lim) is not { } t || t.Value < 0x1f)
            {
                return null;
            }
            off = t.Next;
            tag = t.Value;
        }
        if (off >= lim)
        {
            return null;
        }
        var l0 = b[off++];
        long len;
        if ((l0 & 0x80) == 0)
        {
            len = l0;
        }
        else
        {
            var n = l0 & 0x7f;
            if (n == 0)
            {
                return null;
            }
            len = 0;
            for (var i = 0; i < n; i++)
            {
                if (off >= lim || len >= 1 << 23)
                {
                    return null;
                }
                len = (len << 8) | b[off++];
                if (len == 0)
                {
                    return null;
                }
            }
            if (len < 0x80)
            {
                return null;
            }
        }
        if (len > lim - off)
        {
            return null;
        }
        return new Tlv(b0 >> 6, (b0 & 0x20) != 0, tag, off, off + (int)len);
    }

    /// <summary>Go <c>parseBase128Int</c>: (утга, дараагийн offset), эсвэл null (&gt; 5 байт, 0x80-аар эхэлсэн, &gt; 2^31 − 1, таслагдсан).</summary>
    private static (int Value, int Next)? Base128(byte[] b, int off, int lim)
    {
        long v = 0;
        for (var shifted = 0; off < lim; shifted++)
        {
            if (shifted == 5)
            {
                return null;
            }
            var x = b[off];
            if (shifted == 0 && x == 0x80)
            {
                return null;
            }
            v = (v << 7) | (long)(x & 0x7f);
            off++;
            if ((x & 0x80) == 0)
            {
                return v > int.MaxValue ? null : ((int)v, off);
            }
        }
        return null;
    }

    /// <summary>Go <c>parseObjectIdentifier</c>: хоосон биш, дэд танигч бүр <see cref="Base128"/>-аар зөв.</summary>
    private static bool OidContent(byte[] b, int off, int end)
    {
        if (off >= end)
        {
            return false;
        }
        while (off < end)
        {
            if (Base128(b, off, end) is not { } t)
            {
                return false;
            }
            off = t.Next;
        }
        return true;
    }

    /// <summary>
    /// Анхдагч цуцлалт: core-ийн <see cref="OcspRevocationChecker"/> (навчны AIA-ийн OCSP; Go/TS дүрэм — OCSP unknown →
    /// "revoked", thisUpdate ∈ [now − 48 ц, now + 5 мин], nextUpdate өнгөрөөгүй; issuer leaf-ийг гаргасан эсэх ба CertID-ийг
    /// тулгана). Хариугүй бол <see cref="EidOcspException"/> — <see cref="VerifyAsync"/> "unknown" болгоно.
    /// </summary>
    internal static async Task<string> DefaultRevocationAsync(X509Certificate2 leaf, X509Certificate2? issuer, CancellationToken ct)
    {
        var status = await DefaultOcsp.Value.CheckAsync(leaf, issuer, ct).ConfigureAwait(false);
        return status switch
        {
            RevocationStatus.Good => "good",
            RevocationStatus.Revoked => "revoked",
            _ => "unknown",
        };
    }

    /// <summary>§6.1 алхам 7–12, payload-ийн гишүүдээр (Go <c>parseQRPayload</c>; шалгалт, алдааны кодын дараалал ижил).</summary>
    private static (long Iat, List<KeyValuePair<string, string>> Data, string Source, byte[]? Photo) CheckClaims(
        List<QrJson.Member> members, QrExpect expect, string etsi, DateTimeOffset now)
    {
        EidQrException Claims(string r) => Err(EidQrErrorCodes.ClaimsInvalid, r);
        var c = QrJson.Map(members);
        var iss = QrJson.Str(c.GetValueOrDefault("iss"));
        var sub = QrJson.Str(c.GetValueOrDefault("sub"));
        var aud = QrJson.Str(c.GetValueOrDefault("aud"));
        var rpName = QrJson.Str(c.GetValueOrDefault("rp_name"));
        var sid = QrJson.Str(c.GetValueOrDefault("sid"));
        var nonce = QrJson.Str(c.GetValueOrDefault("nonce"));
        var statement = QrJson.Str(c.GetValueOrDefault("statement"));
        if (iss is null || sub is null || aud is null || rpName is null || sid is null || nonce is null || statement is null)
        {
            throw Claims("iss/sub/aud/rp_name/sid/nonce/statement тэмдэгт мөр биш");
        }
        if (QrJson.Int(c.GetValueOrDefault("iat")) is not { } iat || QrJson.Int(c.GetValueOrDefault("exp")) is not { } exp)
        {
            throw Claims("iat/exp бүхэл тоо биш");
        }
        var wantIss = string.IsNullOrEmpty(expect.Issuer) ? DefaultIssuer : expect.Issuer;
        if (iss != wantIss)
        {
            throw Claims("iss таарсангүй");
        }
        if (sub.Length == 0 || sub != etsi)
        {
            throw Claims("sub гэрчилгээний serialNumber-тэй таарсангүй");
        }
        if (statement != Statement(rpName))
        {
            throw Claims("statement загвартай таарсангүй");
        }
        // 8–10.
        if (string.IsNullOrEmpty(expect.RpUuid) || !EqualFold(aud, expect.RpUuid))
        {
            throw Err(EidQrErrorCodes.AudienceMismatch, "aud (RP UUID) таарсангүй");
        }
        if (string.IsNullOrEmpty(expect.SessionId) || sid != expect.SessionId)
        {
            throw Err(EidQrErrorCodes.SessionMismatch, "sid таарсангүй");
        }
        if (string.IsNullOrEmpty(expect.Nonce) || nonce != expect.Nonce)
        {
            throw Err(EidQrErrorCodes.NonceMismatch, "nonce таарсангүй");
        }
        // 11. Go-ийн int64 арифметик: exp − iat wrap хийнэ; time.Unix(s, 0) нь s + 62135596800-ийг int64-д хадгална (wrap),
        // Time.Add saturate хийнэ; бүхэл секундээр (iat-д бутархай байхгүй тул now-ийн бутархай шийдвэрт нөлөөлөхгүй).
        var span = unchecked(exp - iat);
        if (span <= 0 || span > MaxAgeSeconds)
        {
            throw Claims("exp − iat нь (0, 300] биш");
        }
        var nowSec = now.ToUnixTimeSeconds() + UnixToInternal;
        if (unchecked(iat + UnixToInternal) > nowSec + SkewSeconds)
        {
            throw Err(EidQrErrorCodes.NotYetValid, "iat ирээдүйд");
        }
        var expSec = unchecked(exp + UnixToInternal);
        var expEnd = unchecked(expSec + SkewSeconds);
        if (expEnd < expSec)
        {
            expEnd = long.MaxValue;
        }
        if (nowSec >= expEnd)
        {
            throw Err(EidQrErrorCodes.Expired, "presentation хугацаа дууссан");
        }
        // 12.
        var (data, source, photo) = CheckData(c.GetValueOrDefault("data"));
        return (iat, data, source, photo);
    }

    /// <summary>
    /// Go <c>strings.EqualFold</c>: Unicode-ийн энгийн case folding-оор тэнцүү, code point тус бүрээр (ASCII үсэг том/жижгээр;
    /// жишээ нь KELVIN SIGN = k, LONG S = s; U+0130 / U+0131 зөвхөн өөртэйгөө).
    /// </summary>
    internal static bool EqualFold(string s, string t)
    {
        int i = 0, j = 0;
        while (i < s.Length && j < t.Length)
        {
            Rune.DecodeFromUtf16(s.AsSpan(i), out var a, out var na);
            Rune.DecodeFromUtf16(t.AsSpan(j), out var b, out var nb);
            i += na;
            j += nb;
            int sr = a.Value, tr = b.Value;
            if (sr == tr)
            {
                continue;
            }
            if (tr < sr)
            {
                (sr, tr) = (tr, sr);
            }
            if (tr < 0x80)
            {
                if (sr is >= 'A' and <= 'Z' && tr == sr + 'a' - 'A')
                {
                    continue;
                }
                return false;
            }
            if (SimpleFold(sr) != SimpleFold(tr))
            {
                return false;
            }
        }
        return i == s.Length && j == t.Length;
    }

    private static int SimpleFold(int r) =>
        r is 0x130 or 0x131 ? r : Rune.ToLowerInvariant(Rune.ToUpperInvariant(new Rune(r))).Value;

    internal static string Statement(string rpName) => "Та " + rpName + "-д «Миний мэдээлэл» хэсгийн бүх мэдээллийг хуваалцах гэж байна";

    /// <summary>Go <c>parseQRData</c> (§6.1 алхам 12, §1.3 хязгаар). Алдааны текстэд түлхүүр / утга орохгүй.</summary>
    private static (List<KeyValuePair<string, string>> Data, string Source, byte[]? Photo) CheckData(string? raw)
    {
        EidQrException Bad(string r) => Err(EidQrErrorCodes.DataInvalid, r);
        var members = QrJson.Members(raw) ?? throw Bad("data объект биш");
        if (members.Any(m => m.Key is not ("source" or "fields" or "photo")))
        {
            throw Bad("data-д илүү гишүүн");
        }
        var d = QrJson.Map(members);
        if (QrJson.Str(d.GetValueOrDefault("source")) is not { } source || !SourceRe.IsMatch(source))
        {
            throw Bad("source буруу");
        }
        var fields = QrJson.Members(d.GetValueOrDefault("fields")) ?? throw Bad("fields объект биш");
        if (fields.Count > MaxFields)
        {
            throw Bad("fields > 128");
        }
        var list = new List<KeyValuePair<string, string>>();
        foreach (var f in fields)
        {
            if (!KeyOk(f.Key))
            {
                throw Bad("түлхүүр буруу (1–64 code point, хяналтын тэмдэгтгүй)");
            }
            var val = QrJson.Str(f.Raw) ?? throw Bad("утга тэмдэгт мөр биш");
            if (Encoding.UTF8.GetByteCount(val) > MaxValueBytes || val.Contains('\0'))
            {
                throw Bad("утга > 2048 байт эсвэл U+0000");
            }
            list.Add(new KeyValuePair<string, string>(f.Key, val));
        }
        byte[]? photo = null;
        if (d.TryGetValue("photo", out var photoRaw))
        {
            var photoB64 = QrJson.Str(photoRaw) ?? throw Bad("photo тэмдэгт мөр биш");
            photo = StdB64OrNull(photoB64);
            if (photo is null || photo.Length > MaxPhotoBytes || photo.Length < 3 || photo[0] != 0xFF || photo[1] != 0xD8 || photo[2] != 0xFF)
            {
                throw Bad("photo: strict base64 JPEG ≤ 150 KiB биш");
            }
        }
        // §1.3: fields хоосон бол photo заавал.
        if (list.Count == 0 && photo is null)
        {
            throw Bad("fields хоосон, photo алга");
        }
        return (list, source, photo);
    }

    private static bool KeyOk(string k)
    {
        int n = 0;
        foreach (var r in k.EnumerateRunes())
        {
            if (r.Value <= 0x1F || (r.Value >= 0x7F && r.Value <= 0x9F) || r.Value == 0xFFFD) return false; // CA checkMyQRKey
            n++;
        }
        return n >= 1 && n <= MaxKeyChars;
    }

    /// <summary>
    /// Go <c>base64.RawURLEncoding.Strict()</c>: padding-гүй base64url, ашиглагдаагүй сүүлийн битүүд тэг (canonical) —
    /// <see cref="Convert.FromBase64String"/> тэдгээрийг үл тоодог тул дахин кодлоход яг ижил байх ёстой.
    /// </summary>
    internal static byte[]? B64UrlOrNull(string s)
    {
        if (!SegRe.IsMatch(s) || s.Length % 4 == 1) return null;
        var t = s.Replace('-', '+').Replace('_', '/');
        t = t.PadRight(t.Length + ((4 - (t.Length % 4)) % 4), '=');
        byte[] b;
        try
        {
            b = Convert.FromBase64String(t);
        }
        catch (FormatException)
        {
            return null;
        }
        return Convert.ToBase64String(b) == t ? b : null;
    }

    /// <summary>Strict стандарт base64 (padding-тэй, мөр таслалгүй, канон): дахин кодлоход яг ижил байх ёстой.</summary>
    internal static byte[]? StdB64OrNull(string s)
    {
        if (s.Length % 4 != 0) return null;
        foreach (var ch in s)
        {
            if (!(ch is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '+' or '/' or '=')) return null;
        }
        byte[] b;
        try
        {
            b = Convert.FromBase64String(s);
        }
        catch (FormatException)
        {
            return null;
        }
        return Convert.ToBase64String(b) == s ? b : null;
    }

    /// <summary>Тест/stub-д: гэрчилгээний serial (жижиг hex, эхний тэггүй) — vector-ийн <c>revocation</c> түлхүүр.</summary>
    internal static string SerialHex(X509Certificate2 c)
    {
        var s = c.SerialNumber.TrimStart('0').ToLowerInvariant();
        return s == "" ? "0" : s;
    }
}

/// <summary><see cref="EidQrClient.StartAsync"/>-ийн оролт.</summary>
/// <param name="Qr">Скан хийсэн мөр (<c>EIDMN-QR1:&lt;token&gt;</c>).</param>
/// <param name="Nonce">RP nonce (16–128 printable ASCII); null бол SDK base64url(16 санамсаргүй байт) = 22 тэмдэгт үүсгэнэ.</param>
/// <param name="RelyingPartyName">Дэд системийн шошго (лог); null бол <see cref="EidQrOptions.RpName"/>. JWS-д бүртгэлийн нэр орно.</param>
public sealed record QrStartRequest(string Qr, string? Nonce = null, string? RelyingPartyName = null);

/// <summary>Эхлүүлсэн session — JSON-оор хадгалж (stateless backend) Result/Check/Verify-д дамжуулна.</summary>
/// <param name="SessionId">CA-ийн session ID.</param>
/// <param name="Nonce">JWS-д хүлээгдэх nonce.</param>
public sealed record QrSession(string SessionId, string Nonce);

/// <summary>Гарын үсэг зурсан иргэн (гэрчилгээний subject-ээс).</summary>
/// <param name="Certificate">Иргэний QUALIFIED SIGN гэрчилгээ (x5c[0]).</param>
/// <param name="Etsi">ETSI дугаар (subject serialNumber = JWS <c>sub</c>), ж: PNOMN-….</param>
/// <param name="GivenName">Нэр (GN).</param>
/// <param name="Surname">Овог (SN).</param>
/// <param name="CommonName">CN.</param>
public sealed record QrSigner(X509Certificate2 Certificate, string Etsi, string? GivenName, string? Surname, string? CommonName);

/// <summary>Шалгагдсан «Миний QR» presentation.</summary>
/// <param name="Jws">Түүхий compact JWS (аудит / маргаан).</param>
/// <param name="Claims">Payload (iss, sub, aud, rp_name, sid, nonce, iat, exp, statement, data).</param>
/// <param name="Data">«Миний мэдээлэл»-ийн <c>fields</c> — payload-ийн дарааллаар, түлхүүр яг хэвээр.</param>
/// <param name="Source">Мэдээллийн эх сурвалж (<c>data.source</c>: dan, passport, citizenid …).</param>
/// <param name="Photo">Нүүрний JPEG (байвал).</param>
/// <param name="Signer">Иргэн.</param>
/// <param name="SignedAt"><c>iat</c>.</param>
/// <param name="Sha256">hex SHA-256(signingInput) — CA-ийн аудитын <c>qrsha</c>-тэй тэнцүү.</param>
public sealed record QrResult(string Jws, JsonElement Claims, IReadOnlyList<KeyValuePair<string, string>> Data,
    string Source, byte[]? Photo, QrSigner Signer, DateTimeOffset SignedAt, string Sha256);

/// <summary><see cref="EidQr.VerifyAsync"/>-ийн хүлээлт.</summary>
/// <param name="RpUuid">Таны RP UUID (<c>aud</c>, том/жижиг үсэг ялгахгүй).</param>
/// <param name="SessionId"><see cref="QrSession.SessionId"/>.</param>
/// <param name="Nonce"><see cref="QrSession.Nonce"/> (яг).</param>
/// <param name="Issuer">null = <see cref="EidQr.DefaultIssuer"/>.</param>
/// <param name="Now">null = одоо.</param>
public sealed record QrExpect(string RpUuid, string SessionId, string Nonce, string? Issuer = null, DateTimeOffset? Now = null);

/// <summary>Итгэлийн тохиргоо; null талбар бүр анхдагчтай.</summary>
/// <param name="Anchors">Итгэмжлэгдсэн root (null/хоосон = шигтгэсэн үндэсний root 01).</param>
/// <param name="Intermediates">Завсрын CA (null = шигтгэсэн 02–04, <see cref="EidTrust.CitizenIntermediatesPem"/>). x5c[1] үргэлж зөвхөн завсрын нэр дэвшигч.</param>
/// <param name="AllowedIssuerSkis">Навчийг шууд гаргасан CA-ийн SKI (hex, ":" зөвшөөрнө; null/хоосон = <see cref="EidQr.CitizenIssuingCaSki"/>).</param>
/// <param name="Revocation">
/// (навч, олгогч) → "good" | "revoked" | "unknown"; null = AIA-ийн OCSP (<see cref="OcspRevocationChecker"/>: OCSP unknown →
/// "revoked", 48 ц). Exception = "unknown". Олгогчийн гэрчилгээг <see cref="EidQr.VerifyAsync"/> дуусахад Dispose хийнэ —
/// хадгалах бол хуулбарла.
/// </param>
/// <param name="RevocationSoftFail">true бол "unknown"-г хүлээн авна (анхдагч hard-fail).</param>
public sealed record QrTrust(IReadOnlyList<X509Certificate2>? Anchors = null, IReadOnlyList<X509Certificate2>? Intermediates = null,
    IReadOnlyList<string>? AllowedIssuerSkis = null, Func<X509Certificate2, X509Certificate2?, Task<string>>? Revocation = null,
    bool RevocationSoftFail = false);

/// <summary><see cref="EidQrClient.CheckAsync(QrSession, CancellationToken)"/>-ийн хариу.</summary>
/// <param name="Complete">false бол иргэн хараахан хариулаагүй.</param>
/// <param name="Result">Complete бол шалгасан presentation.</param>
public sealed record QrCheck(bool Complete, QrResult? Result);

/// <summary>Алдааны кодууд (<see cref="EidQrException.Code"/>) — Go / TS SDK-тэй ижил.</summary>
public static class EidQrErrorCodes
{
    /// <summary>Скан хийсэн мөр eID «Миний QR» биш (клиент талын).</summary>
    public const string FormatInvalid = "QR_FORMAT_INVALID";
    /// <summary>404: токен танигдахгүй / хугацаа дууссан (120 с) / ашиглагдсан → шинэ QR гаргуул.</summary>
    public const string TokenInvalid = "QR_TOKEN_INVALID";
    /// <summary>ResultAsync-ийн хүлээх хугацаа дууссан ч иргэн хараахан хариулаагүй (CA-ийн session идэвхтэй) — дахин Result / Check.</summary>
    public const string Pending = "QR_PENDING";
    /// <summary>Session амжилтгүй (<see cref="EidQrException.EndResult"/>: USER_REFUSED, TIMEOUT г.м.).</summary>
    public const string SessionFailed = "SESSION_FAILED";
    /// <summary>RP-API-ийн бусад HTTP алдаа (серверийн code-гүй); <see cref="EidQrException.HttpStatus"/>-г үз.</summary>
    public const string HttpError = "HTTP_ERROR";
    /// <summary>Сүлжээ / timeout.</summary>
    public const string NetworkError = "NETWORK_ERROR";
    /// <summary>JWS-ийн бүтэц / payload JSON буруу.</summary>
    public const string JwsMalformed = "QR_JWS_MALFORMED";
    /// <summary>header (alg PS256, typ, x5c 2 гэрчилгээ) буруу.</summary>
    public const string HeaderInvalid = "QR_HEADER_INVALID";
    /// <summary>Гинж / навчны профайл (QUALIFIED, contentCommitment, олгогч SKI, RSA ≥ 2048, хугацаа).</summary>
    public const string ChainInvalid = "QR_CHAIN_INVALID";
    /// <summary>Иргэний гэрчилгээ цуцлагдсан.</summary>
    public const string CertRevoked = "QR_CERT_REVOKED";
    /// <summary>Цуцлалтын төлөв тодорхойгүй (hard-fail).</summary>
    public const string RevocationUnknown = "QR_REVOCATION_UNKNOWN";
    /// <summary>PS256 гарын үсэг таарсангүй.</summary>
    public const string SignatureInvalid = "QR_SIGNATURE_INVALID";
    /// <summary>Claim (iss, sub, statement, iat/exp …) буруу.</summary>
    public const string ClaimsInvalid = "QR_CLAIMS_INVALID";
    /// <summary>aud ≠ RP UUID.</summary>
    public const string AudienceMismatch = "QR_AUDIENCE_MISMATCH";
    /// <summary>sid ≠ session.</summary>
    public const string SessionMismatch = "QR_SESSION_MISMATCH";
    /// <summary>nonce ≠ таны nonce.</summary>
    public const string NonceMismatch = "QR_NONCE_MISMATCH";
    /// <summary>iat ирээдүйд (+60 с-ээс их).</summary>
    public const string NotYetValid = "QR_NOT_YET_VALID";
    /// <summary>exp + 60 с өнгөрсөн.</summary>
    public const string Expired = "QR_EXPIRED";
    /// <summary>data (source, fields, photo) хязгаар зөрчсөн.</summary>
    public const string DataInvalid = "QR_DATA_INVALID";
    /// <summary>410 — presentation аль хэдийн нэг удаа уншигдсан эсвэл хугацаа дууссан → шинэ QR уншуул.</summary>
    public const string PresentationGone = "QR_PRESENTATION_GONE";
}

/// <summary>«Миний QR»-ийн алдаа. <see cref="Code"/> тогтвортой — үүгээр салаална; <see cref="Exception.Message"/> зөвхөн лог.</summary>
public sealed class EidQrException : Exception
{
    /// <summary>Тогтвортой код: <see cref="EidQrErrorCodes"/>-ийн нэг, эсвэл серверийн <c>code</c> (ж: REQUEST_INVALID).</summary>
    public string Code { get; }

    /// <summary>RP-API-ийн HTTP статус (серверийн алдаанд), бусад үед null.</summary>
    public int? HttpStatus { get; init; }

    /// <summary><c>SESSION_FAILED</c>-д session-ий endResult (USER_REFUSED, TIMEOUT …).</summary>
    public string? EndResult { get; init; }

    /// <summary>Шинэ алдаа.</summary>
    public EidQrException(string code, string reason, Exception? inner = null) : base(code + ": " + reason, inner)
    {
        Code = code;
    }
}
