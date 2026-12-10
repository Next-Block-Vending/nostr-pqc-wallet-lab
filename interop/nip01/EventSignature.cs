using System.Globalization;
using SHA256 = System.Security.Cryptography.SHA256;
using System.Text;
using NBitcoin.Secp256k1;

namespace Nostr.PqcLab.Nip01;

public static class Nip01EventVerifier
{
    private const long LargestSafeInteger = (1L << 53) - 1;

    private static bool IsLowerHex(string? text, int length) =>
        text?.Length == length && text.All(char.IsAsciiHexDigitLower);

    internal static string Preimage(string pubkey, long createdAt, int kind, IReadOnlyList<IReadOnlyList<string>> tags, string content)
    {
        if (!IsLowerHex(pubkey, 64)) throw new ArgumentException("Expected a lowercase x-only public key.", nameof(pubkey));
        // Match this lab's cross-runtime event envelope, including JavaScript's exact integer range.
        if (createdAt < 0 || createdAt > LargestSafeInteger) throw new ArgumentOutOfRangeException(nameof(createdAt));
        if (kind is < 0 or > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(kind));
        var json = new StringBuilder("[0,");
        Nip01Json.AppendString(json, pubkey);
        json.Append(',').Append(createdAt.ToString(CultureInfo.InvariantCulture));
        json.Append(',').Append(kind.ToString(CultureInfo.InvariantCulture)).Append(',');
        Nip01Json.AppendTags(json, tags);
        json.Append(',');
        Nip01Json.AppendString(json, content);
        return json.Append(']').ToString();
    }

    public static string ComputeEventId(string pubkey, long createdAt, int kind, IReadOnlyList<IReadOnlyList<string>> tags, string content)
    {
        var json = Preimage(pubkey, createdAt, kind, tags, content);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json))).ToLowerInvariant();
    }

    internal static bool VerifyHash(string pubkey, string hash, string signature)
    {
        if (!IsLowerHex(pubkey, 64) || !IsLowerHex(hash, 64) || !IsLowerHex(signature, 128)) return false;
        return ECXOnlyPubKey.TryCreate(Convert.FromHexString(pubkey), out var publicKey) &&
            SecpSchnorrSignature.TryCreate(Convert.FromHexString(signature), out var proof) &&
            publicKey.SigVerifyBIP340(proof, Convert.FromHexString(hash));
    }

    public static bool VerifyIdAndSignature(string id, string pubkey, long createdAt, int kind,
        IReadOnlyList<IReadOnlyList<string>> tags, string content, string signature, out string reason)
    {
        reason = "Invalid Nostr event fields.";
        if (!IsLowerHex(id, 64) || !IsLowerHex(signature, 128)) return false;
        string actual;
        try { actual = ComputeEventId(pubkey, createdAt, kind, tags, content); }
        catch (ArgumentException) { return false; }
        if (!string.Equals(actual, id, StringComparison.Ordinal))
        {
            reason = "Nostr event ID mismatch.";
            return false;
        }
        if (!VerifyHash(pubkey, actual, signature))
        {
            reason = "Nostr event signature rejected.";
            return false;
        }
        reason = string.Empty;
        return true;
    }
}
