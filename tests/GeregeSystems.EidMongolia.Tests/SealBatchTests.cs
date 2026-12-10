using System;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Xunit;

namespace GeregeSystems.EidMongolia.Tests;

/// <summary>CA 2026-12-10 <c>POST /seal/{orgEtsi}/batch</c> (dto.SealBatchRequest / SealBatchResponse).</summary>
public class SealBatchTests
{
    private const string Org = "NTRMN-6235972";
    private const string DocId = "0b7d2c9e-41f6-4a3d-8e52-7c1a9f0e6d24";

    private static string Reply(System.Text.Json.JsonElement body, ECDsa key, byte[] certDer, int[]? tamper = null)
    {
        var sigs = body.GetProperty("items").EnumerateArray().Select((it, i) =>
        {
            var digest = Convert.FromBase64String(it.GetProperty("digest").GetString()!);
            var bits = digest.Length * 8;
            var sig = key.SignHash(tamper is not null && tamper.Contains(i) ? SHA256.HashData(digest) : digest, DSASignatureFormat.Rfc3279DerSequence);
            return "{\"value\":\"" + Convert.ToBase64String(sig) + "\",\"signatureAlgorithm\":\"ecdsa-with-SHA" + bits + "\"}";
        });
        return "{\"orgEtsi\":\"" + Org + "\",\"signatures\":[" + string.Join(",", sigs) + "],\"cert\":{\"value\":\"" +
            Convert.ToBase64String(certDer) + "\",\"certificateLevel\":\"QUALIFIED\"},\"sealedAt\":\"2026-12-10T04:05:06Z\"}";
    }

    private static SealBatchItem Item(string text, string? hash = null) => new()
    {
        Digest = (hash switch { "SHA-384" => SHA384.HashData(System.Text.Encoding.UTF8.GetBytes(text)), "SHA-512" => SHA512.HashData(System.Text.Encoding.UTF8.GetBytes(text)), _ => SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text)) }),
        HashAlgorithm = hash,
    };

    [Fact]
    public async Task OrderPreservedAndEachSignatureVerified()
    {
        var (key, der) = SealTests.SealCert(X509KeyUsageFlags.NonRepudiation);
        using var disposeKey = key;
        var (c, h, _) = Rig.Create(r => Rig.Json(200, Reply(r.Json(), key, der)));
        var items = new[] { Item("a"), Item("b", "SHA-384"), Item("c", "SHA-512"), Item("d") };
        var r = await c.Seal.SealBatchAsync(Org, items);
        Assert.Equal("POST", h.Last.Method);
        Assert.Equal("/seal/" + Org + "/batch", h.Last.Path);
        Assert.Equal("Bearer " + Rig.Creds.ApiSecret, h.Last.Request.Headers.Authorization!.ToString());
        var sent = h.Last.Json();
        Assert.Equal("items", string.Join(",", sent.EnumerateObject().Select(p => p.Name)));
        var arr = sent.GetProperty("items").EnumerateArray().ToList();
        Assert.Equal(new[] { "SHA256", "SHA384", "SHA512", "SHA256" }, arr.Select(x => x.GetProperty("hashType").GetString()));
        Assert.Equal(items.Select(i => Convert.ToBase64String(i.Digest)), arr.Select(x => x.GetProperty("digest").GetString()));
        Assert.Equal(Org, r.OrgEtsi);
        Assert.Equal(der, r.Certificate);
        Assert.Equal(CertificateLevels.Qualified, r.CertificateLevel);
        Assert.Equal(new DateTimeOffset(2026, 12, 10, 4, 5, 6, TimeSpan.Zero), r.SealedAt);
        Assert.NotNull(r.Raw);
        Assert.Equal(4, r.Signatures.Count);
        Assert.Equal(new[] { "ecdsa-with-SHA256", "ecdsa-with-SHA384", "ecdsa-with-SHA512", "ecdsa-with-SHA256" }, r.Signatures.Select(s => s.SignatureAlgorithm));
        for (var i = 0; i < items.Length; i++)
        {
            Assert.True(key.VerifyHash(items[i].Digest, r.Signatures[i].Signature, DSASignatureFormat.Rfc3279DerSequence));
        }
    }

    [Fact]
    public async Task DocIdRevIndexSentPerItem()
    {
        var (key, der) = SealTests.SealCert(X509KeyUsageFlags.NonRepudiation);
        using var disposeKey = key;
        var (c, h, _) = Rig.Create(r => Rig.Json(200, Reply(r.Json(), key, der)));
        await c.Seal.SealBatchAsync(Org, new[] { Item("a") with { DocId = DocId, RevIndex = 2 }, Item("b") });
        var arr = h.Last.Json().GetProperty("items").EnumerateArray().ToList();
        Assert.Equal(DocId, arr[0].GetProperty("docId").GetString());
        Assert.Equal(2, arr[0].GetProperty("revIndex").GetInt32());
        Assert.False(arr[1].TryGetProperty("docId", out _));
        Assert.False(arr[1].TryGetProperty("revIndex", out _));
        Assert.All(arr.SelectMany(a => a.EnumerateObject()).Select(p => p.Name), n => Assert.Contains(n, new[] { "digest", "hashType", "docId", "revIndex" }));
    }

    [Fact]
    public async Task ClientSideValidationSendsNothing()
    {
        var (c, h, _) = Rig.Create(_ => Rig.Json(500, "{}"));
        await Assert.ThrowsAsync<ArgumentException>(() => c.Seal.SealBatchAsync(Org, Array.Empty<SealBatchItem>()));
        var tooMany = Enumerable.Range(0, SealService.MaxSealBatch + 1).Select(i => Item("x" + i)).ToArray();
        await Assert.ThrowsAsync<ArgumentException>(() => c.Seal.SealBatchAsync(Org, tooMany));
        var bad = new[]
        {
            Item("a") with { Digest = new byte[31] },
            Item("a") with { HashAlgorithm = "MD5" },
            Item("a") with { DocId = DocId },
            Item("a") with { DocId = "DOC-1", RevIndex = 1 },
            Item("a") with { DocId = DocId, RevIndex = 17 },
        };
        foreach (var b in bad)
        {
            var e = await Assert.ThrowsAsync<ArgumentException>(() => c.Seal.SealBatchAsync(Org, new[] { Item("ok"), b }));
            Assert.StartsWith("items[1]: ", e.Message, StringComparison.Ordinal);
        }
        await Assert.ThrowsAsync<ArgumentNullException>(() => c.Seal.SealBatchAsync(Org, null!));
        Assert.Empty(h.Requests);
    }

    [Fact]
    public async Task MaxBatchAccepted()
    {
        var (key, der) = SealTests.SealCert(X509KeyUsageFlags.NonRepudiation);
        using var disposeKey = key;
        var (c, h, _) = Rig.Create(r => Rig.Json(200, Reply(r.Json(), key, der)));
        var r = await c.Seal.SealBatchAsync(Org, Enumerable.Range(0, SealService.MaxSealBatch).Select(i => Item("x" + i)).ToArray());
        Assert.Equal(100, r.Signatures.Count);
        Assert.Equal(100, h.Last.Json().GetProperty("items").GetArrayLength());
    }

    [Fact]
    public async Task TamperedSignatureRejectedWithIndex()
    {
        var (key, der) = SealTests.SealCert(X509KeyUsageFlags.NonRepudiation);
        using var disposeKey = key;
        var (c, _, _) = Rig.Create(r => Rig.Json(200, Reply(r.Json(), key, der, new[] { 1 })));
        var e = await Assert.ThrowsAsync<EidValidationException>(() => c.Seal.SealBatchAsync(Org, new[] { Item("a"), Item("b"), Item("c") }));
        Assert.Equal(ValidationReasons.SealSignature, e.Reason);
        Assert.Contains("signatures[1]", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task MalformedResponses()
    {
        var (key, der) = SealTests.SealCert(X509KeyUsageFlags.NonRepudiation);
        using var disposeKey = key;
        // гарын үсгийн тоо таарахгүй
        var (c1, _, _) = Rig.Create(r => Rig.Json(200, Reply(System.Text.Json.JsonDocument.Parse("{\"items\":[" + string.Join(",", r.Json().GetProperty("items").EnumerateArray().Skip(1).Select(x => x.GetRawText())) + "]}").RootElement, key, der)));
        var e1 = await Assert.ThrowsAsync<EidValidationException>(() => c1.Seal.SealBatchAsync(Org, new[] { Item("a"), Item("b") }));
        Assert.Equal(ValidationReasons.ResponseMalformed, e1.Reason);
        // cert алга
        var (c2, _, _) = Rig.Create(200, "{\"orgEtsi\":\"" + Org + "\",\"signatures\":[]}");
        Assert.Equal(ValidationReasons.ResponseMalformed, (await Assert.ThrowsAsync<EidValidationException>(() => c2.Seal.SealBatchAsync(Org, new[] { Item("a") }))).Reason);
        // e-Seal биш гэрчилгээ
        var (k3, d3) = SealTests.SealCert(X509KeyUsageFlags.DigitalSignature);
        using var disposeK3 = k3;
        var (c3, _, _) = Rig.Create(r => Rig.Json(200, Reply(r.Json(), k3, d3)));
        Assert.Equal(ValidationReasons.SealNotSealCertificate, (await Assert.ThrowsAsync<EidValidationException>(() => c3.Seal.SealBatchAsync(Org, new[] { Item("a") }))).Reason);
    }

    [Fact]
    public async Task ErrorMapping()
    {
        var items = new[] { Item("a"), Item("b") };
        var (c1, _, _) = Rig.Create(400, "{\"error\":\"items[1]: digest давхардсан\",\"code\":\"REQUEST_INVALID\"}");
        var e1 = await Assert.ThrowsAsync<EidRequestInvalidException>(() => c1.Seal.SealBatchAsync(Org, items));
        Assert.Equal(400, e1.Status);
        Assert.Equal(EidErrorCodes.RequestInvalid, e1.Code);
        Assert.False(e1.Retryable);
        Assert.DoesNotContain(Org, e1.Message, StringComparison.Ordinal);

        var (c2, _, _) = Rig.Create(503, "{\"error\":\"timeout\",\"code\":\"SEAL_BATCH_TIMEOUT\"}");
        var e2 = await Assert.ThrowsAnyAsync<EidApiException>(() => c2.Seal.SealBatchAsync(Org, items));
        Assert.Equal(503, e2.Status);
        Assert.Equal(EidErrorCodes.SealBatchTimeout, e2.Code);
        Assert.True(e2.Retryable);

        var (c3, _, _) = Rig.Create(_ => Rig.Json(429, "{\"error\":\"хэт олон\",\"code\":\"RATE_LIMITED\"}", "12"));
        var e3 = await Assert.ThrowsAnyAsync<EidApiException>(() => c3.Seal.SealBatchAsync(Org, items));
        Assert.True(e3.Retryable);
        Assert.Equal(TimeSpan.FromSeconds(12), e3.RetryAfter);

        var (c4, _, _) = Rig.Create(403, "{\"error\":\"эрхгүй\"}");
        await Assert.ThrowsAsync<EidForbiddenException>(() => c4.Seal.SealBatchAsync(Org, items));
        var (c5, _, _) = Rig.Create(409, "{\"error\":\"x\",\"code\":\"SEAL_NOT_ISSUED\"}");
        await Assert.ThrowsAsync<EidSealNotIssuedException>(() => c5.Seal.SealBatchAsync(Org, items));
        var (c6, _, _) = Rig.Create(503, "{\"error\":\"x\",\"code\":\"SEAL_SERVICE_DISABLED\",\"service\":\"sealing\"}");
        await Assert.ThrowsAsync<EidSealServiceDisabledException>(() => c6.Seal.SealBatchAsync(Org, items));
    }

    /// <summary>CA dto.SealBatchRequest / SealBatchItem-ийн JSON түлхүүрүүд (DisallowUnknownFields).</summary>
    [Fact]
    public void WireFieldsAreCaDto()
    {
        Assert.Equal(new[] { "items" }, PdfTests.JsonNames(typeof(SealWireBatchRequest)));
        Assert.Equal(new[] { "digest", "docId", "hashType", "revIndex" }, PdfTests.JsonNames(typeof(SealWireRequest)).OrderBy(x => x, StringComparer.Ordinal));
    }
}
