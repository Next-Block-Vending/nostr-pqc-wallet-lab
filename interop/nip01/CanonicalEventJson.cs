using System.Buffers;
using System.Globalization;
using System.Text;

namespace Nostr.PqcLab.Nip01;

public static class Nip01Json
{
    // RFC 8259 string escapes, with the seven short forms specified by NIP-01.
    public static void AppendString(StringBuilder output, string value)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(value);
        output.Append('"');
        ReadOnlySpan<char> remaining = value.AsSpan();
        while (!remaining.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(remaining, out var scalar, out var consumed) != OperationStatus.Done)
                throw new ArgumentException("Nostr text must contain Unicode scalar values.", nameof(value));

            string? escape = scalar.Value switch
            {
                8 => "\\b", 9 => "\\t", 10 => "\\n", 12 => "\\f", 13 => "\\r",
                34 => "\\\"", 92 => "\\\\",
                < 32 => "\\u" + scalar.Value.ToString("x4", CultureInfo.InvariantCulture),
                _ => null
            };
            if (escape is null) output.Append(remaining[..consumed]);
            else output.Append(escape);
            remaining = remaining[consumed..];
        }
        output.Append('"');
    }

    public static void AppendTags(StringBuilder output, IReadOnlyList<IReadOnlyList<string>> tags)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(tags);
        output.Append('[');
        for (int i = 0; i < tags.Count; ++i)
        {
            var tag = tags[i];
            if (tag is null || tag.Count == 0)
                throw new ArgumentException("Each Nostr tag requires at least one string.", nameof(tags));
            if (i != 0) output.Append(',');
            output.Append('[');
            for (int j = 0; j < tag.Count; ++j)
            {
                if (j != 0) output.Append(',');
                AppendString(output, tag[j]);
            }
            output.Append(']');
        }
        output.Append(']');
    }
}
