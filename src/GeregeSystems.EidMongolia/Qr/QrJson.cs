using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace GeregeSystems.EidMongolia.Qr;

/// <summary>
/// «Миний QR»-ийн хатуу JSON уншигч — Go reference (<c>verifyQR</c>: <c>jsonObject</c> / <c>jsonString</c> / <c>jsonInt</c>,
/// хатуу хувилбар) ба Swift / Kotlin-ийн хатуу задлагчтай ижил дүрэм, SDK бүр ижил байт дээр ижил шийдвэр гаргахын тулд:
/// хатуу UTF-8; JSON хоосон зай нь зөвхөн SP, HT, CR, LF (BOM алдаа); <see cref="Members"/> — яг нэг объект, гишүүд
/// дарааллаар, тэр түвшинд давхардсан нэргүй (escape тайлсны дараа), объектын дараа зөвхөн хоосон зай; гишүүний утгыг
/// түүхий текстээр (RFC 8259 дүрмээр шалгасан) — дотор нь давхардсан нэр алдаа биш; массив / объектын үүр ≤
/// <see cref="MaxDepth"/> (гадна объект орно; System.Text.Json-ийн анхдагч), шалгагч iterative тул ямар ч оролт stack
/// дуусгахгүй; хос үүсгээгүй surrogate escape хэзээ ч хүчинтэй мөр биш — <see cref="Str"/> null буцаана,
/// <see cref="LoneSurrogate"/> текстийн хаана ч олно (гишүүний нэрэнд U+FFFD болж, нэрийн дүрэм бүр татгалзана);
/// <see cref="Int"/> — Go <c>strconv.ParseInt(raw, 10, 64)</c>. SDK-ийн бусад JSON-д хэрэглэхгүй (System.Text.Json).
/// </summary>
internal static class QrJson
{
    /// <summary>Нэг баримт дахь массив / объектын үүр, гадна объект орно (System.Text.Json-ийн анхдагч, Swift / Kotlin).</summary>
    internal const int MaxDepth = 64;

    private const char Replacement = '\uFFFD';

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Объектын нэг гишүүн: тайлсан нэр ба утгын түүхий JSON текст (хоосон зайгүй).</summary>
    internal readonly record struct Member(string Key, string Raw);

    /// <summary>Хатуу UTF-8 (Go <c>utf8.Valid</c>: overlong, surrogate, &gt; U+10FFFF-гүй) → текст; эс бөгөөс null.</summary>
    internal static string? Utf8(byte[] b)
    {
        try
        {
            return StrictUtf8.GetString(b);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    /// <summary>Go <c>jsonObject</c>: нэг JSON объектын гишүүд дарааллаар, эсвэл null (объект биш, давхардсан нэр, илүү өгөгдөл).</summary>
    internal static List<Member>? Members(string? s)
    {
        if (string.IsNullOrEmpty(s))
        {
            return null;
        }
        var n = s.Length;
        var p = Ws(s, 0);
        if (p >= n || s[p] != '{')
        {
            return null;
        }
        p = Ws(s, p + 1);
        var list = new List<Member>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        if (p < n && s[p] == '}')
        {
            p++;
        }
        else
        {
            while (true)
            {
                if (p >= n || s[p] != '"')
                {
                    return null;
                }
                var e = SkipString(s, p);
                if (e < 0)
                {
                    return null;
                }
                var k = Unquote(s, p, e, strict: false)!;
                if (!seen.Add(k))
                {
                    return null;
                }
                p = Ws(s, e);
                if (p >= n || s[p] != ':')
                {
                    return null;
                }
                p = Ws(s, p + 1);
                var ve = SkipValue(s, p);
                if (ve < 0)
                {
                    return null;
                }
                list.Add(new Member(k, s.Substring(p, ve - p)));
                p = Ws(s, ve);
                if (p >= n)
                {
                    return null;
                }
                var c = s[p++];
                if (c == '}')
                {
                    break;
                }
                if (c != ',')
                {
                    return null;
                }
                p = Ws(s, p);
            }
        }
        return Ws(s, p) == n ? list : null;
    }

    /// <summary>Гишүүд нэрээр (нэр давхардахгүй — <see cref="Members"/> татгалзана).</summary>
    internal static Dictionary<string, string> Map(List<Member> members)
    {
        var m = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var x in members)
        {
            m[x.Key] = x.Raw;
        }
        return m;
    }

    /// <summary>Go <c>jsonString</c>: raw нь JSON мөр бол тайлсан утга, эс бөгөөс null (алга, null, тоо …, хос үүсгээгүй surrogate escape).</summary>
    internal static string? Str(string? raw) =>
        string.IsNullOrEmpty(raw) || raw[0] != '"' ? null : Unquote(raw, 0, raw.Length, strict: true);

    /// <summary>Шалгасан JSON текстийн аль нэг мөрөнд хос үүсгээгүй UTF-16 surrogate escape байгаа эсэх.</summary>
    internal static bool LoneSurrogate(string s)
    {
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] != '\\')
            {
                continue;
            }
            if (s[i + 1] != 'u')
            {
                i++;
                continue;
            }
            var r = Hex4(s, i + 2);
            i += 5;
            if (!char.IsSurrogate((char)r))
            {
                continue;
            }
            var r2 = i + 6 < s.Length && s[i + 1] == '\\' && s[i + 2] == 'u' ? Hex4(s, i + 3) : -1;
            if (!char.IsHighSurrogate((char)r) || r2 < 0 || !char.IsLowSurrogate((char)r2))
            {
                return true;
            }
            i += 6;
        }
        return false;
    }

    /// <summary>Go <c>jsonInt</c>: raw нь int64-д багтах бүхэл тооны literal бол утга, эс бөгөөс null.</summary>
    internal static long? Int(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return null;
        }
        for (var i = 0; i < raw.Length; i++)
        {
            if (!(raw[i] is >= '0' and <= '9') && !(i == 0 && raw[i] == '-'))
            {
                return null;
            }
        }
        return long.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var v) ? v : null;
    }

    /// <summary>JSON массивын элементүүдийн түүхий текст (raw-ийг <see cref="Members"/> шалгасан), массив биш бол null.</summary>
    internal static List<string>? Elements(string? raw)
    {
        if (string.IsNullOrEmpty(raw) || raw[0] != '[')
        {
            return null;
        }
        var list = new List<string>();
        var p = Ws(raw, 1);
        if (p < raw.Length && raw[p] == ']')
        {
            return list;
        }
        while (true)
        {
            var e = SkipValue(raw, p);
            if (e < 0)
            {
                return null;
            }
            list.Add(raw.Substring(p, e - p));
            p = Ws(raw, e);
            if (p >= raw.Length)
            {
                return null;
            }
            var c = raw[p++];
            if (c == ']')
            {
                return list;
            }
            if (c != ',')
            {
                return null;
            }
            p = Ws(raw, p);
        }
    }

    private static int Ws(string s, int p)
    {
        while (p < s.Length && s[p] is ' ' or '\t' or '\n' or '\r')
        {
            p++;
        }
        return p;
    }

    /// <summary>p-ээс эхлэх гишүүний нэг утга (iterative; гадна объектын доор ≤ <see cref="MaxDepth"/> − 1 үүр) → түүний дараах индекс, эсвэл -1.</summary>
    internal static int SkipValue(string s, int p)
    {
        var n = s.Length;
        var objects = new bool[16]; // нээлттэй савнууд: true = объект, false = массив
        var depth = 0;
        while (true)
        {
            // p-д утга эхэлнэ.
            if (p >= n)
            {
                return -1;
            }
            var c = s[p];
            if (c is '{' or '[')
            {
                if (depth == MaxDepth - 1)
                {
                    return -1;
                }
                if (depth == objects.Length)
                {
                    Array.Resize(ref objects, depth * 2);
                }
                objects[depth++] = c == '{';
                p = Ws(s, p + 1);
                if (p < n && s[p] == (c == '{' ? '}' : ']'))
                {
                    depth--;
                    p++;
                }
                else
                {
                    if (c == '{' && (p = MemberName(s, p)) < 0)
                    {
                        return -1;
                    }
                    continue;
                }
            }
            else if (c == '"')
            {
                if ((p = SkipString(s, p)) < 0)
                {
                    return -1;
                }
            }
            else if (c is 't' or 'f' or 'n')
            {
                var w = c == 't' ? "true" : c == 'f' ? "false" : "null";
                if (string.CompareOrdinal(s, p, w, 0, w.Length) != 0)
                {
                    return -1;
                }
                p += w.Length;
            }
            else if (c == '-' || c is >= '0' and <= '9')
            {
                if ((p = SkipNumber(s, p)) < 0)
                {
                    return -1;
                }
            }
            else
            {
                return -1;
            }
            // p-д утга дууссан: дараагийн утга эсвэл төгсгөл хүртэл савыг хаана.
            while (true)
            {
                if (depth == 0)
                {
                    return p;
                }
                p = Ws(s, p);
                if (p >= n)
                {
                    return -1;
                }
                var d = s[p];
                var obj = objects[depth - 1];
                if (d == ',')
                {
                    p = Ws(s, p + 1);
                    if (obj && (p = MemberName(s, p)) < 0)
                    {
                        return -1;
                    }
                    break;
                }
                if (d != (obj ? '}' : ']'))
                {
                    return -1;
                }
                depth--;
                p++;
            }
        }
    }

    /// <summary>p-д <c>"нэр" :</c> → утгын индекс (хоосон зайн дараа), эсвэл -1.</summary>
    private static int MemberName(string s, int p)
    {
        if (p >= s.Length || s[p] != '"')
        {
            return -1;
        }
        if ((p = SkipString(s, p)) < 0)
        {
            return -1;
        }
        p = Ws(s, p);
        if (p >= s.Length || s[p] != ':')
        {
            return -1;
        }
        return Ws(s, p + 1);
    }

    /// <summary>p-д JSON мөрийн literal (s[p] == '"') → хаалтын хашилтын дараах индекс, эсвэл -1.</summary>
    private static int SkipString(string s, int p)
    {
        var n = s.Length;
        var i = p + 1;
        while (i < n)
        {
            var c = s[i];
            if (c == '"')
            {
                return i + 1;
            }
            if (c < 0x20)
            {
                return -1;
            }
            if (c != '\\')
            {
                i++;
                continue;
            }
            if (i + 1 >= n)
            {
                return -1;
            }
            var e = s[i + 1];
            if (e == 'u')
            {
                if (i + 6 > n)
                {
                    return -1;
                }
                for (var k = 2; k < 6; k++)
                {
                    if (HexVal(s[i + k]) < 0)
                    {
                        return -1;
                    }
                }
                i += 6;
            }
            else if (e is '"' or '\\' or '/' or 'b' or 'f' or 'n' or 'r' or 't')
            {
                i += 2;
            }
            else
            {
                return -1;
            }
        }
        return -1;
    }

    /// <summary>p-д RFC 8259 тоо → түүний дараах индекс, эсвэл -1.</summary>
    private static int SkipNumber(string s, int p)
    {
        var n = s.Length;
        if (s[p] == '-')
        {
            p++;
        }
        if (p >= n)
        {
            return -1;
        }
        if (s[p] == '0')
        {
            p++;
        }
        else if (s[p] is >= '1' and <= '9')
        {
            while (p < n && s[p] is >= '0' and <= '9')
            {
                p++;
            }
        }
        else
        {
            return -1;
        }
        if (p < n && s[p] == '.')
        {
            var d = ++p;
            while (p < n && s[p] is >= '0' and <= '9')
            {
                p++;
            }
            if (p == d)
            {
                return -1;
            }
        }
        if (p < n && s[p] is 'e' or 'E')
        {
            p++;
            if (p < n && s[p] is '+' or '-')
            {
                p++;
            }
            var d = p;
            while (p < n && s[p] is >= '0' and <= '9')
            {
                p++;
            }
            if (p == d)
            {
                return -1;
            }
        }
        return p;
    }

    /// <summary>
    /// Шалгасан s[a, b) мөрийн literal-ийг тайлна; хос үүсгээгүй surrogate escape → strict бол null, эс бөгөөс U+FFFD.
    /// </summary>
    private static string? Unquote(string s, int a, int b, bool strict)
    {
        var end = b - 1; // хаалтын хашилт
        var sb = new StringBuilder(end - a);
        var i = a + 1;
        while (i < end)
        {
            var c = s[i];
            if (c != '\\')
            {
                sb.Append(c);
                i++;
                continue;
            }
            var e = s[i + 1];
            i += 2;
            if (e == 'u')
            {
                var r = (char)Hex4(s, i);
                i += 4;
                if (!char.IsSurrogate(r))
                {
                    sb.Append(r);
                    continue;
                }
                var r2 = i + 6 <= end && s[i] == '\\' && s[i + 1] == 'u' ? Hex4(s, i + 2) : -1;
                if (char.IsHighSurrogate(r) && r2 >= 0 && char.IsLowSurrogate((char)r2))
                {
                    sb.Append(r).Append((char)r2);
                    i += 6;
                }
                else
                {
                    if (strict)
                    {
                        return null;
                    }
                    sb.Append(Replacement);
                }
                continue;
            }
            sb.Append(e switch
            {
                'b' => '\b',
                'f' => '\f',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                _ => e, // " \ /
            });
        }
        return sb.ToString();
    }

    private static int Hex4(string s, int i)
    {
        var v = 0;
        for (var k = 0; k < 4; k++)
        {
            var h = HexVal(s[i + k]);
            if (h < 0)
            {
                return -1;
            }
            v = (v << 4) | h;
        }
        return v;
    }

    private static int HexVal(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };
}
