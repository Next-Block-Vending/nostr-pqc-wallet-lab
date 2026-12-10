using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Nostr.PqcLab.Nip01;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

// Consumes the existing enrollment.mjs {record, proof} and its complete single-service roster checkpoint.
internal static class ServiceEnrollment
{
    internal sealed record Verified(long Generation, string Digest, ServicePairing Pins);
    private sealed record Record(long Generation, long Start, long End, string Status, string Signing, string Kem, string Digest);
    private static InvalidDataException Refused() => new("Service enrollment or checkpoint refused");
    private static JsonElement ReadSource(JsonElement source) => source.ValueKind == JsonValueKind.String ? ReadFile(source.GetString()!) : source;
    internal static JsonElement ReadFile(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        long size = file.Length;
        if (size is < 1 or > 32768) throw Refused();
        var raw = new byte[(int)size];
        file.ReadExactly(raw);
        if (file.ReadByte() != -1) throw Refused();
        using var parsed = JsonDocument.Parse(raw, new JsonDocumentOptions { MaxDepth = 6 });
        return parsed.RootElement.Clone();
    }
    private static Record Check(JsonElement row, string scope, string service, MLDsaPublicKeyParameters issuer)
    {
        const string domain = "nextblock-pilot-enrollment-v1";
        var e = row.GetProperty("record");
        if (e.ValueKind != JsonValueKind.Array || e.GetArrayLength() != 9 || e[0].GetString() != domain ||
            e[1].GetString() != scope || e[2].GetString() != service) throw Refused();
        long gen = e[3].GetInt64(), start = e[4].GetInt64(), end = e[5].GetInt64();
        string status = e[6].GetString()!, signing = e[7].GetString()!, kem = e[8].GetString()!;
        if (gen is < 1 or > 9007199254740991 || start < 0 || end > 9007199254740991 || end <= start ||
            end - start > 30L * 24 * 3600 || status is not ("active" or "revoked") ||
            signing.Length > 4096 || kem.Length > 2200 || (status == "revoked" && (signing != "" || kem != ""))) throw Refused();
        var text = new StringBuilder("[");
        foreach (var value in new[] { domain, scope, service }) { Nip01Json.AppendString(text, value); text.Append(','); }
        foreach (long number in new[] { gen, start, end }) text.Append(number.ToString(CultureInfo.InvariantCulture)).Append(',');
        Nip01Json.AppendString(text, status); text.Append(','); Nip01Json.AppendString(text, signing); text.Append(',');
        Nip01Json.AppendString(text, kem);
        byte[] bytes = new UTF8Encoding(false, true).GetBytes(text.Append(']').ToString());
        string proof = row.GetProperty("proof").GetString()!;
        if (proof.Length != 4412) throw Refused();
        byte[] signature = Convert.FromBase64String(proof);
        if (signature.Length != 3309 || Convert.ToBase64String(signature) != proof) throw Refused();
        var verifier = SignerUtilities.GetSigner("ML-DSA-65");
        verifier.Init(false, issuer);
        verifier.BlockUpdate(bytes, 0, bytes.Length);
        if (!verifier.VerifySignature(signature)) throw Refused();
        return new(gen, start, end, status, signing, kem, Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant());
    }
    internal static Verified Resolve(JsonElement candidate, JsonElement trustedRoster, string scope, string service, string relay,
        MLDsaPublicKeyParameters issuer, long now)
    {
        var roster = ReadSource(trustedRoster);
        if (roster.ValueKind != JsonValueKind.Array || roster.GetArrayLength() != 1) throw Refused();
        var expected = Check(roster[0], scope, service, issuer);
        var actual = Check(ReadSource(candidate), scope, service, issuer);
        if (actual.Digest != expected.Digest || actual.Status != "active" || now < actual.Start || now >= actual.End) throw Refused();
        var pins = new ServicePairing(service, relay, scope, actual.Signing, actual.Kem);
        pins.ValidateKeys();
        return new(actual.Generation, actual.Digest, pins);
    }
}
