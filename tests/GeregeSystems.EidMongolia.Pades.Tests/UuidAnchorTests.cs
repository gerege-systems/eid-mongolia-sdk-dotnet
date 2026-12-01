using Xunit;

namespace GeregeSystems.EidMongolia.Pades.Tests;

/// <summary>docId / verify URL-ийн UUID (EidPades.IsUuid) — бүтэн мөр; төгсгөлийн "\n" "$"-аар тааруулагддаг байсан.</summary>
public class UuidAnchorTests
{
    private const string Uuid = "6f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f";

    [Fact]
    public void IsUuidMatchesTheWholeString()
    {
        Assert.True(EidPades.IsUuid(Uuid));
        Assert.False(EidPades.IsUuid(Uuid + "\n"));
        Assert.False(EidPades.IsUuid(Uuid + "\r\n"));
        Assert.False(EidPades.IsUuid(Uuid.ToUpperInvariant()));
    }
}
