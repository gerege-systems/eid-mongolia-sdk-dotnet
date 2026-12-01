using System;
using System.Collections.Generic;

namespace GeregeSystems.EidMongolia.Pades.Pdf;

/// <summary>
/// Go reference pdfwork.StreamGuard (v0.33.0) — нэг уншигчийн хувьд stream-ийг (DSS-ийн зүйл, хуучин DSS-ийн дахин уншилт,
/// e-Seal-ийн дардас) уншиж болох эсэх. Go-ийн уншигч stream-ийг уншихдаа толгойн /Length, /Filter, /DecodeParms-ийг кэшгүй
/// resolve хийж, /Predictor 12 үед 1+Columns байтын буфер хуваарилдаг тул Go эдгээрийг «аюултай» гэж алгасдаг. Энэ уншигч
/// (<see cref="PdfDocument"/>) объект бүрийг кэшлэж, /Columns-ийг 2^20-оор хязгаарладаг ч дүгнэлт ба бичих байт Go-тэй ижил
/// байхын тулд яг ижил дүрмийг хэрэглэнэ. Stream аюултай:
/// <list type="bullet">
/// <item>/Length, /Filter эсвэл /DecodeParms (ямар ч гүнд, ≤ 32) object stream доторх объект руу заасан;</item>
/// <item>/Filter эсвэл /DecodeParms дотор ямар ч шууд бус лавлагаа (гүн &gt; 32 — аюултай);</item>
/// <item>/DecodeParms-ийн параметрийн толь (эсвэл массивын элемент, гүн ≤ 4) /Predictor-той бөгөөд энэ нь бүхэл 1 биш;</item>
/// <item>/Length нь энгийн объект руу заасан лавлагаа бөгөөд түүнийг resolve хийх уншилт 4 KiB-аас их (Go-ийн уншигч файлыг
/// 64 байтаар, 4096-д зэрэгцсэн хэсгээр уншдаг — тэр тооцоог давтана) эсвэл утга нь бүхэл биш. Объект бүрийг нэг удаа хэмжинэ.</item>
/// </list>
/// Бусад түлхүүр (/Resources, /Type …) хамаагүй. Дуудагч аюултай stream-ийг алгасна (нотолгоо алга) эсвэл уншилтын алдаа
/// аль хэдийн fatal бол алдаа өгнө.
/// </summary>
internal sealed class StreamGuard
{
    /// <summary>Шууд бус /Length-ийг resolve хийхэд унших дээд байт (Go maxLengthObjBytes).</summary>
    private const long MaxLengthObjBytes = 4 << 10;

    /// <summary>Go pdfwork-ийн нэг уншилтын дээд хэмжээ (readQuantum) ба уншигчийн буфер (4096).</summary>
    private const long ReadQuantum = 64;
    private const long BufferSize = 4096;

    private readonly PdfDocument _r;
    private readonly HashSet<uint> _in = new();
    private readonly Dictionary<uint, bool> _length = new();

    public StreamGuard(PdfDocument r)
    {
        _r = r;
        foreach (var e in r.Xref)
            if (e.InStream) _in.Add(e.Ptr.Id);
    }

    private static readonly string[] HeaderKeys = { "Length", "Filter", "DecodeParms" };
    private static readonly string[] ParamKeys = { "Filter", "DecodeParms" };

    /// <summary>v нь уншиж болохгүй stream.</summary>
    public bool Unsafe(PdfValue v)
    {
        if (v.Data is not PdfStream s) return false;
        var h = s.Header;
        foreach (var k in HeaderKeys)
            if (h.TryGetValue(k, out var e) && RefsInto(e, 0)) return true;
        foreach (var k in ParamKeys)
            if (h.TryGetValue(k, out var e) && HasRef(e, 0)) return true;
        if (h.TryGetValue("DecodeParms", out var dp) && Predictor(dp, 0)) return true;
        if (h.TryGetValue("Length", out var len) && len is ObjPtr p)
        {
            if (!_length.TryGetValue(p.Id, out var ok))
            {
                ok = MeasureLength(p);
                _length[p.Id] = ok;
            }
            if (!ok) return true;
        }
        return false;
    }

    /// <summary>Go refsInto — v (лавлагаа, толь, массив; гүн ≤ 32) object stream доторх объект руу заасан лавлагаатай.</summary>
    private bool RefsInto(object? v, int depth)
    {
        if (depth > 32) return false;
        switch (v)
        {
            case ObjPtr p:
                return _in.Contains(p.Id);
            case PdfDict d:
                foreach (var x in d.Values)
                    if (RefsInto(x, depth + 1)) return true;
                return false;
            case PdfArray a:
                foreach (var x in a)
                    if (RefsInto(x, depth + 1)) return true;
                return false;
            case PdfStream st:
                return RefsInto(st.Header, depth + 1);
        }
        return false;
    }

    /// <summary>Go hasRef — v нь шууд бус лавлагаа эсвэл түүнийг агуулсан (гүн &gt; 32 → true).</summary>
    private static bool HasRef(object? v, int depth)
    {
        if (depth > 32) return true;
        switch (v)
        {
            case ObjPtr:
                return true;
            case PdfDict d:
                foreach (var x in d.Values)
                    if (HasRef(x, depth + 1)) return true;
                return false;
            case PdfArray a:
                foreach (var x in a)
                    if (HasRef(x, depth + 1)) return true;
                return false;
        }
        return false;
    }

    /// <summary>Go predictor — v-ийн параметрийн толь (толь өөрөө эсвэл массивын элемент, гүн ≤ 4) /Predictor-той, бүхэл 1 биш.</summary>
    private static bool Predictor(object? v, int depth)
    {
        if (depth > 4) return true;
        switch (v)
        {
            case PdfDict d:
                return d.TryGetValue("Predictor", out var p) && !(p is long l && l == 1);
            case PdfArray a:
                foreach (var x in a)
                    if (Predictor(x, depth + 1)) return true;
                return false;
        }
        return false;
    }

    /// <summary>
    /// Go measureLength — шууд бус /Length p-г resolve хийх уншилт ≤ <see cref="MaxLengthObjBytes"/> бөгөөд утга нь бүхэл. Go-ийн
    /// уншигч объектыг xref offset-оос «N G obj» … «endobj» болон дараагийн нэг байт хүртэл уншдаг; уншилт бүр ≤ 64 байт ба
    /// 4096-д зэрэгцсэн хилээр тасардаг тул тэр уншилтуудын нийлбэрийг тооцно.
    /// </summary>
    private bool MeasureLength(ObjPtr p)
    {
        var xr = _r.Xref;
        if (p.Id >= (uint)xr.Count) return false;
        var e = xr[(int)p.Id];
        if (e.Ptr != p || e.InStream || e.Offset <= 0) return false;
        var f = _r.Bytes;
        if (e.Offset >= f.Length) return false;
        int end;
        try
        {
            var lx = new Lexer(f, (int)e.Offset, f.Length);
            if (lx.ReadObject() is not ObjDef { Obj: long } def || def.Ptr != p) return false;
            end = lx.Offset + 1; // Go-ийн уншигч токены төгсгөлийг тогтоох дараагийн байтыг мөн ачаална
        }
        catch (Exception ex) when (Prechecks.IsParseError(ex))
        {
            return false;
        }
        if (end > f.Length) return false; // Go: файлын төгсгөлөөс цааш уншилт → panic
        long charged = 0;
        for (long at = e.Offset; at < end;)
        {
            long n = Math.Min(Math.Min(ReadQuantum, BufferSize - at % BufferSize), f.Length - at);
            charged += n;
            at += n;
        }
        return charged <= MaxLengthObjBytes;
    }
}
