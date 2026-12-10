using System.Globalization;
using System.Text;
using Nostr.PqcLab.Nip01;

namespace Nostr.PqcLab.Protocol;

// Compact JSON.stringify-compatible text for the pilot's fixed array transcripts.
// Preserve Unicode scalars, order and normalization exactly as supplied.
public static class ProfileJson
{
    private static readonly UTF8Encoding Utf8 = new(false, true);

    public static byte[] Strings(params string[] values)
    {
        var text = new StringBuilder("[");
        for (int i = 0; i < values.Length; i++)
        {
            if (i > 0) text.Append(',');
            Nip01Json.AppendString(text, values[i]);
        }
        return Utf8.GetBytes(text.Append(']').ToString());
    }

    public static byte[] Event(string domain, string? scope, string author, long time, int kind, string[][] tags, string content)
    {
        var text = new StringBuilder("[");
        Nip01Json.AppendString(text, domain);
        if (scope is not null) { text.Append(','); Nip01Json.AppendString(text, scope); }
        text.Append(','); Nip01Json.AppendString(text, author);
        text.Append(',').Append(time.ToString(CultureInfo.InvariantCulture));
        text.Append(',').Append(kind.ToString(CultureInfo.InvariantCulture)).Append(',');
        Nip01Json.AppendTags(text, tags);
        text.Append(','); Nip01Json.AppendString(text, content);
        return Utf8.GetBytes(text.Append(']').ToString());
    }
}
