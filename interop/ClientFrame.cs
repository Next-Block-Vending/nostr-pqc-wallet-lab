using System.Text;
using System.Text.Json;

namespace Nostr.PqcLab.Protocol;

internal static class ClientFrame
{
    private const int MaxEventBytes = 32768;
    private const long MaxJavaScriptInteger = 9007199254740991;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly string[] Fields = ["id", "pubkey", "created_at", "kind", "tags", "content", "sig"];

    private static bool LowerHex(JsonElement field, int length)
    {
        if (field.ValueKind != JsonValueKind.String) return false;
        var value = field.GetString()!;
        return value.Length == length && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    }

    internal static bool IsEvent(JsonElement ev)
    {
        if (ev.ValueKind != JsonValueKind.Object || StrictUtf8.GetByteCount(ev.GetRawText()) > MaxEventBytes)
            return false;
        // Enumerate before looking up any value. JSON member lookup alone can hide duplicates.
        var names = ev.EnumerateObject().Select(p => p.Name).ToArray();
        if (names.Length != Fields.Length || !Fields.All(names.Contains)) return false;
        var time = ev.GetProperty("created_at");
        var kind = ev.GetProperty("kind");
        var tags = ev.GetProperty("tags");
        return LowerHex(ev.GetProperty("id"), 64) && LowerHex(ev.GetProperty("pubkey"), 64) &&
            LowerHex(ev.GetProperty("sig"), 128) && ev.GetProperty("content").ValueKind == JsonValueKind.String &&
            time.ValueKind == JsonValueKind.Number && time.TryGetInt64(out var seconds) &&
            seconds is >= 0 and <= MaxJavaScriptInteger &&
            kind.ValueKind == JsonValueKind.Number && kind.TryGetInt32(out var number) && number is 23194 or 23195 &&
            tags.ValueKind == JsonValueKind.Array && tags.GetArrayLength() <= 100 &&
            tags.EnumerateArray().All(tag => tag.ValueKind == JsonValueKind.Array &&
                tag.EnumerateArray().All(item => item.ValueKind == JsonValueKind.String));
    }
}
