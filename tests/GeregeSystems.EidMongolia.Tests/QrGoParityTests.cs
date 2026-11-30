using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using GeregeSystems.EidMongolia.Qr;
using Xunit;

namespace GeregeSystems.EidMongolia.Tests;

/// <summary>
/// «Миний QR»-ийн шалгалт Go reference-ийн <c>verifyQR</c>-тэй (eid-mongolia-sdk-go qr.go) дүрэм бүрээр: CA-ийн vector
/// файлд байхгүй оролтод ижил шийдвэр, ижил код — JSON (давхардсан гишүүн, BOM, гүн, хос үүсгээгүй surrogate escape,
/// бүхэл тоо), canonical base64url, гинж (backtracking, CA-ийн хугацаа skew-гүй, AKI зөрөх, x5c[1]-ийн түлхүүр,
/// qcStatements, fail-closed), int64 цагийн арифметик, aud case folding, итгэлийн тохиргоо. TEST ONLY PKI-аар зурна.
/// </summary>
public class QrGoParityTests
{
    private const string Rp = "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
    private const string Sid = "0c1d2e3f-4a5b-4c6d-8e9f-a0b1c2d3e4f5";
    private const string Nonce = "order-1042-test-nonce";
    private const string Etsi = "PNOMN-000000000001";
    private const string RpName = "TEST ONLY Bank";
    private const string QcCompliance = "0.4.0.1862.1.1";
    private const string Data = "{\"source\":\"citizenid\",\"fields\":{\"reg_no\":\"УБ90010112\",\"given_name\":\"Бат\"}}";

    private static readonly DateTimeOffset Now = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly long Iat = Now.ToUnixTimeSeconds();
    private static readonly X500DistinguishedName RootName = new("CN=TEST ONLY QR Root");
    private static readonly X500DistinguishedName CaName = new("CN=TEST ONLY QR Issuing CA");
    private static readonly X500DistinguishedName OtherName = new("CN=TEST ONLY QR Other Root");
    private static readonly Lazy<Pki> P = new(() => new Pki());
    private static int serial = 100;

    // ---------------------------------------------------------------- TEST ONLY PKI

    private sealed class Pki
    {
        public readonly RSA RootKey = RSA.Create(2048);
        public readonly RSA CaKey = RSA.Create(2048);
        public readonly RSA LeafKey = RSA.Create(2048);
        public readonly RSA OtherKey = RSA.Create(2048);
        public readonly X509Certificate2 Root;
        public readonly X509Certificate2 Ca;
        public readonly X509Certificate2 Leaf;

        public Pki()
        {
            Root = IssueCa(RootName, RootName, RootKey, RootKey, Now.AddDays(-30), Now.AddYears(10));
            Ca = IssueCa(RootName, CaName, CaKey, RootKey, Now.AddDays(-30), Now.AddYears(10));
            Leaf = IssueLeaf(CaKey, Ski(CaKey), Qc(Seq(Oid(QcCompliance))), Now.AddDays(-1), Now.AddYears(1), LeafKey);
        }
    }

    private static byte[] Ski(RSA key) => new X509SubjectKeyIdentifierExtension(new PublicKey(key), false).SubjectKeyIdentifierBytes.ToArray();

    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    private static X509Certificate2 Make(CertificateRequest req, X500DistinguishedName issuer, RSA signer, DateTimeOffset nb, DateTimeOffset na)
    {
        var gen = X509SignatureGenerator.CreateForRSA(signer, RSASignaturePadding.Pkcs1);
        var n = ++serial;
        using var c = req.Create(issuer, gen, nb, na, new byte[] { 0x01, (byte)(n >> 8), (byte)n });
        return X509Loader.Load(c.RawData);
    }

    /// <summary>CA: basicConstraints (анхдагч CA:TRUE), keyUsage keyCertSign + cRLSign, SKI (ski = true), AKI = зурагчийн key id.</summary>
    private static X509Certificate2 IssueCa(X500DistinguishedName issuer, X500DistinguishedName subject, RSA key, RSA signer,
        DateTimeOffset nb, DateTimeOffset na, X509BasicConstraintsExtension? bc = null, bool ski = true, params X509Extension[] extra)
    {
        var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(bc ?? new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        if (ski)
        {
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        }
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(Ski(signer)));
        foreach (var e in extra)
        {
            req.CertificateExtensions.Add(e);
        }
        return Make(req, issuer, signer, nb, na);
    }

    private static X500DistinguishedName CitizenName()
    {
        var b = new X500DistinguishedNameBuilder();
        b.AddCountryOrRegion("MN");
        b.Add("2.5.4.4", "DORJ", UniversalTagNumber.UTF8String);
        b.Add("2.5.4.42", "BAT", UniversalTagNumber.UTF8String);
        b.Add("2.5.4.5", Etsi, UniversalTagNumber.PrintableString);
        b.AddCommonName("DORJ BAT");
        return b.Build();
    }

    /// <summary>P-CITIZEN-SIGN шиг навч: CA:FALSE, keyUsage digitalSignature + nonRepudiation, AKI, qcStatements = qc.</summary>
    private static X509Certificate2 IssueLeaf(RSA signer, byte[] aki, byte[] qc, DateTimeOffset nb, DateTimeOffset na, RSA? key = null,
        params X509Extension[] extra)
    {
        var req = new CertificateRequest(CitizenName(), key ?? P.Value.LeafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation, true));
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(aki));
        req.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.1.3", qc, false));
        foreach (var e in extra)
        {
            req.CertificateExtensions.Add(e);
        }
        return Make(req, CaName, signer, nb, na);
    }

    private static X509Certificate2 Leaf(byte[]? qc = null, DateTimeOffset? na = null, byte[]? aki = null, params X509Extension[] extra) =>
        IssueLeaf(P.Value.CaKey, aki ?? Ski(P.Value.CaKey), qc ?? Qc(Seq(Oid(QcCompliance))), Now.AddDays(-1), na ?? Now.AddYears(1), null, extra);

    // ---------------------------------------------------------------- DER

    private static byte[] Tlv(byte tag, params byte[][] parts)
    {
        var content = parts.SelectMany(x => x).ToArray();
        var w = new List<byte> { tag };
        if (content.Length < 0x80)
        {
            w.Add((byte)content.Length);
        }
        else
        {
            w.Add(0x82);
            w.Add((byte)(content.Length >> 8));
            w.Add((byte)content.Length);
        }
        w.AddRange(content);
        return w.ToArray();
    }

    private static byte[] Seq(params byte[][] parts) => Tlv(0x30, parts);

    private static byte[] Qc(params byte[][] statements) => Seq(statements);

    private static byte[] Oid(string oid)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.WriteObjectIdentifier(oid);
        return w.Encode();
    }

    // ---------------------------------------------------------------- JWS

    private static string B64U(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string B64U(string s) => B64U(Encoding.UTF8.GetBytes(s));

    /// <summary>JSON escape <c>\u&lt;hex&gt;</c>.</summary>
    private static string U(string hex) => "\\" + "u" + hex;

    private static string Header(X509Certificate2 leaf, X509Certificate2 inter) =>
        "{\"alg\":\"PS256\",\"typ\":\"eidmn-myqr+jwt\",\"x5c\":[\"" + Convert.ToBase64String(leaf.RawData) + "\",\"" +
        Convert.ToBase64String(inter.RawData) + "\"]}";

    private static string Payload(string iat, string exp, string extra = "") =>
        "{\"iss\":\"https://ca.eidmongolia.mn\",\"sub\":\"" + Etsi + "\",\"aud\":\"" + Rp + "\",\"rp_name\":\"" + RpName + "\",\"sid\":\"" +
        Sid + "\",\"nonce\":\"" + Nonce + "\",\"iat\":" + iat + ",\"exp\":" + exp + ",\"statement\":\"" + EidQr.Statement(RpName) +
        "\",\"data\":" + Data + extra + "}";

    private static string Payload() => Payload(Iat.ToString(), (Iat + 300).ToString());

    private static string SignSegments(string h64, string p64)
    {
        var input = h64 + "." + p64;
        return input + "." + B64U(P.Value.LeafKey.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
    }

    private static string Jws(string header, string payload) => SignSegments(B64U(header), B64U(payload));

    private static string Jws(string payload) => Jws(Header(P.Value.Leaf, P.Value.Ca), payload);

    private static QrTrust Trust(X509Certificate2[]? intermediates = null, string? ski = null, Func<X509Certificate2, X509Certificate2?, Task<string>>? rev = null) => new(
        Anchors: new[] { P.Value.Root },
        Intermediates: intermediates ?? Array.Empty<X509Certificate2>(),
        AllowedIssuerSkis: new[] { ski ?? Hex(Ski(P.Value.CaKey)) },
        Revocation: rev ?? ((_, _) => Task.FromResult("good")));

    private static QrExpect Expect(string rp = Rp) => new(rp, Sid, Nonce, null, Now.AddSeconds(10));

    private static async Task<string> Code(string jws, QrTrust? trust = null, QrExpect? expect = null)
    {
        try
        {
            await EidQr.VerifyAsync(jws, expect ?? Expect(), trust ?? Trust());
            return "OK";
        }
        catch (EidQrException e)
        {
            return e.Code;
        }
    }

    /// <summary>Сүүлийн тэмдэгтийн ашиглагдаагүй бага битийг тавьсан base64url (Go Strict татгалзана; .NET үл тоодог).</summary>
    private static string NonCanonical(string s)
    {
        Assert.True(s.Length % 4 is 2 or 3);
        const string abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        var i = abc.IndexOf(s[^1], StringComparison.Ordinal);
        Assert.Equal(0, i & 1);
        return s[..^1] + abc[i | 1];
    }

    /// <summary>UTF-8 урт 3-т хуваагдахгүй болтол JSON-ий ард хоосон зай нэмнэ.</summary>
    private static string Unaligned(string json)
    {
        while (Encoding.UTF8.GetByteCount(json) % 3 == 0)
        {
            json += " ";
        }
        return json;
    }

    // ---------------------------------------------------------------- тестүүд

    [Fact]
    public async Task BaselineVerifies()
    {
        var r = await EidQr.VerifyAsync(Jws(Payload()), Expect(), Trust());
        Assert.Equal("citizenid", r.Source);
        Assert.Equal("reg_no", r.Data[0].Key);
        Assert.Equal(Etsi, r.Signer.Etsi);
        Assert.Equal(RpName, r.Claims.GetProperty("rp_name").GetString());
    }

    [Fact]
    public async Task DuplicateMembersAreRejectedAtTheLevelsGoChecks()
    {
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(Jws("{\"iss\":\"https://ca.example.test\"," + Payload()[1..])));
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(Jws("{\"" + U("0069") + "ss\":\"https://ca.eidmongolia.mn\"," + Payload()[1..])));
        Assert.Equal(EidQrErrorCodes.HeaderInvalid, await Code(Jws("{\"typ\":\"eidmn-myqr+jwt\"," + Header(P.Value.Leaf, P.Value.Ca)[1..], Payload())));
        Assert.Equal(EidQrErrorCodes.DataInvalid, await Code(Jws(Payload().Replace("\"source\":\"citizenid\"", "\"source\":\"dan\",\"source\":\"citizenid\"", StringComparison.Ordinal))));
        Assert.Equal(EidQrErrorCodes.DataInvalid, await Code(Jws(Payload().Replace("\"given_name\":\"Бат\"", "\"given_name\":\"Бат\",\"given_name\":\"Дорж\"", StringComparison.Ordinal))));
        // Үл мэдэх claim-ийн утга дотор Go давхардлыг шалгахгүй.
        Assert.Equal("OK", await Code(Jws(Payload(Iat.ToString(), (Iat + 300).ToString(), ",\"ext\":{\"a\":1,\"a\":[{\"b\":2,\"b\":3}]}"))));
    }

    [Fact]
    public async Task ByteOrderMarkIsNotWhiteSpace()
    {
        var bom = char.ConvertFromUtf32(0xFEFF);
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(Jws(bom + Payload())));
        Assert.Equal(EidQrErrorCodes.HeaderInvalid, await Code(Jws(bom + Header(P.Value.Leaf, P.Value.Ca), Payload())));
        Assert.Equal("OK", await Code(Jws(" \r\n\t" + Header(P.Value.Leaf, P.Value.Ca) + "\n", "\n " + Payload() + " \t")));
    }

    [Fact]
    public async Task Base64UrlMustBeCanonical()
    {
        var seg = Jws(Unaligned(Header(P.Value.Leaf, P.Value.Ca)), Unaligned(Payload())).Split('.');
        Assert.Equal("OK", await Code(string.Join('.', seg)));
        Assert.Equal(EidQrErrorCodes.SignatureInvalid, await Code(seg[0] + "." + seg[1] + "." + NonCanonical(seg[2])));
        Assert.Equal(EidQrErrorCodes.HeaderInvalid, await Code(SignSegments(NonCanonical(seg[0]), seg[1])));
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(SignSegments(seg[0], NonCanonical(seg[1]))));
        Assert.Null(EidQr.B64UrlOrNull("QR"));
        Assert.NotNull(EidQr.B64UrlOrNull("QQ"));
    }

    [Fact]
    public async Task InvalidUtf8IsRejectedEvenInAnUnknownClaim()
    {
        var p = Encoding.UTF8.GetBytes(Payload(Iat.ToString(), (Iat + 300).ToString(), ",\"ext\":\"#\""));
        p[Array.IndexOf(p, (byte)'#')] = 0xC0;
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(SignSegments(B64U(Header(P.Value.Leaf, P.Value.Ca)), B64U(p))));
    }

    private static string PayloadWith(string extra) => Payload(Iat.ToString(), (Iat + 300).ToString(), extra);

    [Fact]
    public async Task UnpairedSurrogateEscapesAreRejectedEverywhere()
    {
        var lone = U("d800");
        var low = U("dc00");
        // Уншсан мөрийн байрлалын дүрэм кодыг шийднэ (0.18.0 шиг): fields утга / түлхүүр, data-ийн гишүүн, source → DATA;
        // claim → CLAIMS; header → HEADER.
        Assert.Equal(EidQrErrorCodes.DataInvalid, await Code(Jws(Payload().Replace("\"Бат\"", "\"" + lone + "x\"", StringComparison.Ordinal))));
        Assert.Equal(EidQrErrorCodes.DataInvalid, await Code(Jws(Payload().Replace("\"reg_no\"", "\"" + low + "\"", StringComparison.Ordinal))));
        Assert.Equal(EidQrErrorCodes.DataInvalid, await Code(Jws(Payload().Replace("\"source\":", "\"" + low + "\":1,\"source\":", StringComparison.Ordinal))));
        Assert.Equal(EidQrErrorCodes.DataInvalid, await Code(Jws(Payload().Replace("\"citizenid\"", "\"" + low + "\"", StringComparison.Ordinal))));
        Assert.Equal(EidQrErrorCodes.ClaimsInvalid, await Code(Jws(Payload().Replace("\"iss\":\"https://ca.eidmongolia.mn\"", "\"iss\":\"" + low + "\"", StringComparison.Ordinal))));
        Assert.Equal(EidQrErrorCodes.HeaderInvalid, await Code(Jws(Header(P.Value.Leaf, P.Value.Ca).Replace("eidmn-myqr+jwt", lone, StringComparison.Ordinal), Payload())));
        // Уншигддаггүй мөр (үл мэдэх claim-ийн нэр / утга, ямар ч гүнд) → claim-уудын дараа JWS_MALFORMED.
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(Jws("{\"" + low + "\":1," + Payload()[1..])));
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(Jws(PayloadWith(",\"ext\":[{\"a\":\"" + lone + "\"}]"))));
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(Jws(PayloadWith(",\"ext\":\"" + lone + U("0041") + "\""))));
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(Jws(PayloadWith(",\"ext\":\"" + U("de00") + U("d83d") + "\""))));
        // Зөв хос, escape хийсэн backslash-ийн дараах "u", утга дахь шууд U+FFFD — хүлээн авна.
        var fffd = char.ConvertFromUtf32(0xFFFD);
        var ok = PayloadWith(",\"ext\":\"\\\\ud800\"").Replace("\"Бат\"", "\"" + U("d83d") + U("de00") + fffd + "\"", StringComparison.Ordinal);
        var r = await EidQr.VerifyAsync(Jws(ok), Expect(), Trust());
        Assert.Equal(char.ConvertFromUtf32(0x1F600) + fffd, r.Data[1].Value);
        Assert.Null(QrJson.Str("\"" + lone + U("0041") + "\""));
        Assert.True(QrJson.LoneSurrogate("{\"a\":\"" + low + "\"}"));
        Assert.False(QrJson.LoneSurrogate("{\"a\":\"" + U("d83d") + U("de00") + "\"}"));
    }

    [Fact]
    public async Task FieldKeysFollowTheCaKeyCheck()
    {
        // CA checkMyQRKey: 1–64 code point, C0 / C1 удирдлагын тэмдэгтгүй, U+FFFD-гүй (шууд эсвэл escape).
        var keys = new[]
        {
            U("fffd"), "a" + char.ConvertFromUtf32(0xFFFD) + "b", "a" + char.ConvertFromUtf32(0x85), "a" + U("001f"), "", new string('к', 65),
        };
        foreach (var key in keys)
        {
            Assert.Equal(EidQrErrorCodes.DataInvalid, await Code(Jws(Payload().Replace("\"reg_no\"", "\"" + key + "\"", StringComparison.Ordinal))));
        }
        Assert.Equal("OK", await Code(Jws(Payload().Replace("\"reg_no\"", "\"" + new string('к', 63) + char.ConvertFromUtf32(0x1F600) + "\"", StringComparison.Ordinal))));
    }

    [Fact]
    public async Task NestingDepthIs64()
    {
        // 64 үүр, гадна объект орно.
        var inner = QrJson.MaxDepth - 1;
        Assert.NotNull(QrJson.Members("{\"a\":" + new string('[', inner) + new string(']', inner) + "}"));
        Assert.Null(QrJson.Members("{\"a\":" + new string('[', inner + 1) + new string(']', inner + 1) + "}"));
        Assert.NotNull(QrJson.Members("{\"a\":" + string.Concat(Enumerable.Repeat("{\"b\":", inner - 1)) + "[1]" + new string('}', inner - 1) + "}"));
        Assert.Null(QrJson.Members("{\"a\":" + new string('[', 400_000) + "}"));
        var depth = new string('[', inner) + new string(']', inner);
        Assert.Equal("OK", await Code(Jws(PayloadWith(",\"ext\":" + depth))));
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(Jws(PayloadWith(",\"ext\":[" + depth + "]"))));
        Assert.Equal(EidQrErrorCodes.HeaderInvalid, await Code(Jws(Header(P.Value.Leaf, P.Value.Ca).Replace("\"PS256\"", "[" + depth + "]", StringComparison.Ordinal), Payload())));
    }

    [Fact]
    public async Task AcceptedClaimsAreSafeForSystemTextJson()
    {
        // Хүлээн авсан edge case бүрийн Claims-ийг RP-ийн код GetString / Name / GetRawText-ээр throw-гүй уншина; түүхий
        // payload нь JsonDocument.Parse-ийн анхдагч тохиргоогоор задарна.
        var accepted = new[]
        {
            Payload(),
            PayloadWith(",\"ext\":{\"a\":1,\"a\":[{\"b\":2,\"b\":\"" + U("d83d") + U("de00") + "\"}]}"),
            PayloadWith(",\"ext\":" + new string('[', QrJson.MaxDepth - 1) + new string(']', QrJson.MaxDepth - 1)),
            Payload().Replace("\"Бат\"", "\"" + U("d83d") + U("de00") + char.ConvertFromUtf32(0xFFFD) + "\"", StringComparison.Ordinal),
            "\n " + Payload() + " \t",
        };
        foreach (var p in accepted)
        {
            var r = await EidQr.VerifyAsync(Jws(p), Expect(), Trust());
            Walk(r.Claims);
            using var doc = System.Text.Json.JsonDocument.Parse(r.Claims.GetRawText());
            Walk(doc.RootElement);
        }

        static void Walk(System.Text.Json.JsonElement e)
        {
            switch (e.ValueKind)
            {
                case System.Text.Json.JsonValueKind.Object:
                    foreach (var m in e.EnumerateObject())
                    {
                        Assert.NotNull(m.Name);
                        Walk(m.Value);
                    }
                    break;
                case System.Text.Json.JsonValueKind.Array:
                    foreach (var x in e.EnumerateArray())
                    {
                        Walk(x);
                    }
                    break;
                case System.Text.Json.JsonValueKind.String:
                    Assert.NotNull(e.GetString());
                    break;
            }
        }
    }

    [Fact]
    public async Task TrailingNewlinesAreNotAccepted()
    {
        // "$" нь .NET-д төгсгөлийн "\n"-ийн өмнө таардаг — \z.
        Assert.Equal(EidQrErrorCodes.JwsMalformed, await Code(Jws(Payload()) + "\n"));
        Assert.Equal(EidQrErrorCodes.DataInvalid, await Code(Jws(Payload().Replace("\"citizenid\"", "\"dan\\n\"", StringComparison.Ordinal))));
        Assert.Null(EidQr.B64UrlOrNull("QQ\n"));
        Assert.Equal(EidQrErrorCodes.FormatInvalid, Assert.Throws<EidQrException>(() => EidQr.Parse("EIDMN-QR1:" + new string('A', 42) + "\nA")).Code);
        Assert.False(SealRegisterRules.DocId.IsMatch("6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f\n"));
        Assert.False(SealRegisterRules.Hex64.IsMatch(new string('a', 64) + "\n"));
        Assert.False(SealRegisterRules.Org.IsMatch("NTRMN-1\n"));
        Assert.True(SealRegisterRules.DocId.IsMatch("6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f"));
    }

    [Fact]
    public void JsonGrammarIsStrict()
    {
        var bads = new[]
        {
            "{\"a\":1,}", "{\"a\":01}", "{\"a\":1}{}", "{\"a\":1} x", "{\"a\":tru}", "{\"a\":\"" + (char)1 + "\"}", "{\"a\":\"\\x\"}",
            "{\"a\":[1 2]}", "{\"a\" 1}", "[]", "",
        };
        foreach (var bad in bads)
        {
            Assert.Null(QrJson.Members(bad));
        }
        Assert.NotNull(QrJson.Members("{}"));
        Assert.NotNull(QrJson.Members("{\"a\":[-0.5e+3,true,false,null,{\"b\":\"" + U("00e9") + "\"}]}"));
        Assert.Equal(new[] { "\"x\"", "[1,{\"y\":2}]" }, QrJson.Elements("[\"x\" , [1,{\"y\":2}] ]"));
    }

    [Fact]
    public async Task IntegersAreGoParseInt()
    {
        Assert.Equal(0L, QrJson.Int("-0"));
        Assert.Equal(long.MinValue, QrJson.Int("-9223372036854775808"));
        Assert.Equal(long.MaxValue, QrJson.Int("9223372036854775807"));
        Assert.Null(QrJson.Int("9223372036854775808"));
        Assert.Null(QrJson.Int("1.0"));
        Assert.Null(QrJson.Int("1e3"));
        Assert.Null(QrJson.Int("\"1\""));
        Assert.Equal(EidQrErrorCodes.ClaimsInvalid, await Code(Jws(Payload(Iat + ".0", (Iat + 300).ToString()))));
        Assert.Equal(EidQrErrorCodes.ClaimsInvalid, await Code(Jws(Payload(Iat.ToString(), "null"))));
    }

    [Fact]
    public async Task TimeArithmeticIsGos()
    {
        async Task<string> At(long iat, long exp) => await Code(Jws(Payload(iat.ToString(), exp.ToString())));
        // exp − iat int64-д 1 болж wrap; Go time.Unix(iat) өнгөрсөн рүү wrap (ирээдүй биш), exp хол өнгөрсөн → EXPIRED.
        Assert.Equal(EidQrErrorCodes.Expired, await At(long.MaxValue, long.MinValue));
        Assert.Equal(EidQrErrorCodes.Expired, await At(long.MaxValue - 300, long.MaxValue));
        var edge = long.MaxValue - 62135596800L - 300;
        Assert.Equal(EidQrErrorCodes.NotYetValid, await At(edge, edge + 300));
        Assert.Equal(EidQrErrorCodes.Expired, await At(long.MinValue + 1, long.MinValue + 301));
        // Бүхэл секундын хил (now = Iat + 10).
        Assert.Equal("OK", await At(Iat + 70, Iat + 370));
        Assert.Equal(EidQrErrorCodes.NotYetValid, await At(Iat + 71, Iat + 371));
        Assert.Equal("OK", await At(Iat + 10 - 359, Iat + 10 - 59));
        Assert.Equal(EidQrErrorCodes.Expired, await At(Iat + 10 - 360, Iat + 10 - 60));
    }

    [Fact]
    public async Task AudienceIsGoEqualFold()
    {
        string C(int cp) => char.ConvertFromUtf32(cp);
        Assert.True(EidQr.EqualFold(Rp.ToUpperInvariant(), Rp));
        Assert.True(EidQr.EqualFold(C(0x212A), "k")); // KELVIN SIGN
        Assert.True(EidQr.EqualFold(C(0x017F), "S")); // LONG S
        Assert.True(EidQr.EqualFold(C(0x03C2), C(0x03A3))); // final sigma
        Assert.False(EidQr.EqualFold(C(0x0130), "i"));
        Assert.False(EidQr.EqualFold(C(0x0131), "I"));
        Assert.False(EidQr.EqualFold("ab", "abc"));
        Assert.False(EidQr.EqualFold(C(0x00DF), "ss"));
        var p = Payload().Replace("\"aud\":\"" + Rp + "\"", "\"aud\":\"rp-" + C(0x017F) + "et\"", StringComparison.Ordinal);
        Assert.Equal("OK", await Code(Jws(p), expect: Expect("RP-SET")));
        Assert.Equal(EidQrErrorCodes.AudienceMismatch, await Code(Jws(p), expect: Expect("rp-" + C(0x0130) + "et")));
        // Dotted capital I нь i-тэй тэнцэхгүй (ToLowerInvariant-аар тэнцдэг байсан).
        var dotted = Payload().Replace("\"aud\":\"" + Rp + "\"", "\"aud\":\"rp-" + C(0x0130) + "\"", StringComparison.Ordinal);
        Assert.Equal(EidQrErrorCodes.AudienceMismatch, await Code(Jws(dotted), expect: Expect("rp-i")));
    }

    [Fact]
    public async Task ChainBuildingBacktracks()
    {
        var p = P.Value;
        // x5c[1] = нэр, түлхүүр нь олгогч CA-тай ижил боловч итгэлгүй root-ийн гаргасан хуурмаг — мухардал; Go Verify
        // intermediates-ийн жинхэнэ CA-гаар амжина.
        var decoy = IssueCa(OtherName, CaName, p.CaKey, p.OtherKey, Now.AddDays(-1), Now.AddYears(1));
        X509Certificate2? seen = null;
        var t = Trust(new[] { p.Ca }, rev: (_, iss) =>
        {
            seen = iss is null ? null : X509Loader.Load(iss.RawData);
            return Task.FromResult("good");
        });
        Assert.Equal("OK", await Code(Jws(Header(p.Leaf, decoy), Payload()), t));
        Assert.Equal(p.Ca.RawData, seen!.RawData);
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(p.Leaf, decoy), Payload())));
    }

    [Fact]
    public async Task CaValidityHasNoClockSkew()
    {
        var p = P.Value;
        var shortCa = IssueCa(RootName, CaName, p.CaKey, p.RootKey, Now.AddDays(-1), Now.AddSeconds(5));
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(p.Leaf, shortCa), Payload())));
        Assert.Equal("OK", await Code(Jws(Header(Leaf(na: Now.AddSeconds(-20)), p.Ca), Payload())));
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(Leaf(na: Now.AddSeconds(-51)), p.Ca), Payload())));
    }

    [Fact]
    public async Task AuthorityKeyIdMismatchDoesNotExcludeTheIssuer()
    {
        // Go findPotentialParents AKI/SKI-ээр зөвхөн эрэмбэлнэ; гарын үсэг шийднэ.
        Assert.Equal("OK", await Code(Jws(Header(Leaf(aki: new byte[20]), P.Value.Ca), Payload())));
    }

    [Fact]
    public async Task IssuerAllowlistUsesTheFoundIssuersKeyId()
    {
        var p = P.Value;
        // SKI-гүй CA: allowlist нь түүний арга 1-ийн id (SHA-1(subjectPublicKey)) — навчны AKI биш.
        var noSki = IssueCa(RootName, CaName, p.CaKey, p.RootKey, Now.AddDays(-1), Now.AddYears(1), ski: false);
        var forged = Enumerable.Repeat((byte)0xAB, 20).ToArray();
        var leaf = Leaf(aki: forged);
        Assert.Equal("OK", await Code(Jws(Header(leaf, noSki), Payload()), Trust(ski: Hex(Ski(p.CaKey)))));
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(leaf, noSki), Payload()), Trust(ski: Hex(forged))));
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Payload()), Trust(ski: Hex(Ski(p.OtherKey)))));
    }

    [Fact]
    public async Task WeakX5c1IsRejectedEvenOffPath()
    {
        var p = P.Value;
        using var weak = RSA.Create(1024);
        var w = IssueCa(RootName, new X500DistinguishedName("CN=TEST ONLY QR Weak"), weak, p.RootKey, Now.AddDays(-1), Now.AddYears(1));
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(p.Leaf, w), Payload()), Trust(new[] { p.Ca })));
    }

    [Fact]
    public async Task QcStatementsAreParsedLikeGoEncodingAsn1()
    {
        var compliance = Oid(QcCompliance);
        // Go statement-ийн зөвхөн tag дугаар (16)-ыг шалгана: [CONTEXT 16] { QcCompliance } тэнцэнэ; OID-ийн дараах байт үл тоогдоно.
        Assert.Equal("OK", await Code(Jws(Header(Leaf(Qc(Tlv(0xB0, compliance))), P.Value.Ca), Payload())));
        Assert.Equal("OK", await Code(Jws(Header(Leaf(Qc(Seq(compliance, Seq(Oid("0.4.0.1862.1.6.1"))))), P.Value.Ca), Payload())));
        var bad = new[]
        {
            Qc(Seq(compliance), Seq(Oid("1.2.4294967296"))), // дэд танигч ≥ 2^31
            Qc(Seq(compliance), Tlv(0x31, compliance)), // SEQUENCE биш tag
            Qc(Seq(compliance), Seq(new byte[] { 0x02, 0x01, 0x01 })), // OID алга
            new byte[] { 0x30, 0x81, 0x0a }.Concat(Seq(compliance)).ToArray(), // минимал биш урт
            Qc(Seq(compliance)).Concat(new byte[] { 0 }).ToArray(), // SEQUENCE-ийн дараа байт
            Qc(Seq(Oid("0.4.0.1862.1.4"))), // QcCompliance алга → ADVANCED
        };
        foreach (var q in bad)
        {
            var l = Leaf(q);
            Assert.False(EidQr.Qualified(ParsedCert.Parse(l.RawData)), Hex(q));
            Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(l, P.Value.Ca), Payload())));
        }
    }

    [Fact]
    public async Task FailClosedChains()
    {
        var p = P.Value;
        var nb = Now.AddDays(-1);
        var na = Now.AddYears(1);
        var unknownCritical = new X509Extension("1.3.6.1.4.1.99999.1", new byte[] { 0x05, 0x00 }, true);
        var nc = new X509Extension("2.5.29.30", Seq(Tlv(0xA0, Seq(Tlv(0x82, Encoding.ASCII.GetBytes("example.test"))))), false);
        var ncCa = IssueCa(RootName, CaName, p.CaKey, p.RootKey, nb, na, null, true, nc);
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(p.Leaf, ncCa), Payload())));
        var critCa = IssueCa(RootName, CaName, p.CaKey, p.RootKey, nb, na, null, true, unknownCritical);
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(p.Leaf, critCa), Payload())));
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(Leaf(extra: new[] { unknownCritical }), p.Ca), Payload())));
        // X.509 задлагчид ойлгодог боловч SDK-д handled биш critical extension (inhibitAnyPolicy, policyConstraints).
        var inhibit = new X509Extension("2.5.29.54", new byte[] { 0x02, 0x01, 0x00 }, true);
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(p.Leaf, IssueCa(RootName, CaName, p.CaKey, p.RootKey, nb, na, null, true, inhibit)), Payload())));
        var policyConstraints = new X509Extension("2.5.29.36", new byte[] { 0x30, 0x03, 0x80, 0x01, 0x00 }, true);
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(p.Leaf, IssueCa(RootName, CaName, p.CaKey, p.RootKey, nb, na, null, true, policyConstraints)), Payload())));
        // CA биш завсрын гэрчилгээ.
        var notCa = IssueCa(RootName, CaName, p.CaKey, p.RootKey, nb, na, new X509BasicConstraintsExtension(false, false, 0, true));
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(p.Leaf, notCa), Payload())));
        // pathLenConstraint 0 бүхий CA-ийн доор нэг завсрын CA; хязгааргүй ижил CA-тай бол амжина.
        var midName = new X500DistinguishedName("CN=TEST ONLY QR Mid");
        using var midKey = RSA.Create(2048);
        var mid0 = IssueCa(RootName, midName, midKey, p.RootKey, nb, na, new X509BasicConstraintsExtension(true, true, 0, true));
        var mid = IssueCa(RootName, midName, midKey, p.RootKey, nb, na);
        var underMid = IssueCa(midName, CaName, p.CaKey, midKey, nb, na);
        Assert.Equal(EidQrErrorCodes.ChainInvalid, await Code(Jws(Header(p.Leaf, underMid), Payload()), Trust(new[] { mid0 })));
        Assert.Equal("OK", await Code(Jws(Header(p.Leaf, underMid), Payload()), Trust(new[] { mid })));
    }

    [Fact]
    public async Task TrustConfigurationErrors()
    {
        var p = P.Value;
        using var weak = RSA.Create(1024);
        var weakName = new X500DistinguishedName("CN=TEST ONLY Weak Root");
        var weakRoot = IssueCa(weakName, weakName, weak, weak, Now.AddDays(-1), Now.AddYears(1));
        // Go NewValidator: JWS-ийг харахаас өмнө тохиргооны алдаа.
        await Assert.ThrowsAsync<ArgumentException>(() => EidQr.VerifyAsync("x", Expect(), Trust() with { Anchors = new[] { p.Root, weakRoot } }));
        await Assert.ThrowsAsync<ArgumentException>(() => EidQr.VerifyAsync(Jws(Payload()), Expect(), Trust(ski: "not-hex")));
        // Go-ийн normalization: trim, ":" хасах, жижиг үсэг.
        var hex = Hex(Ski(p.CaKey)).ToUpperInvariant();
        var colons = " " + string.Join(":", Enumerable.Range(0, hex.Length / 2).Select(i => hex.Substring(2 * i, 2))) + "\t";
        Assert.Equal("OK", await Code(Jws(Payload()), Trust(ski: colons)));
    }
}
