using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Nostr.PqcLab.Protocol;
using Nostr.Client.Keys;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

// Locally written compatibility types. Wallet and QR are opaque to this transport.
internal class FiveFieldPairing
{
    public string Pubkey { get; set; } = "";
    public string Wallet { get; set; } = "";
    public string Secret { get; set; } = "";
    public string PairingUri { get; set; } = "";
    public string PairingQrCodeUrl { get; set; } = "";
}
internal sealed class ExtendedPairing : FiveFieldPairing
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    [Newtonsoft.Json.JsonProperty(NullValueHandling = Newtonsoft.Json.NullValueHandling.Ignore)]
    public string? PqCapabilityRef { get; set; }
}

internal static class PairingModel
{
    private static InvalidDataException Refused() => new("Pairing policy refused");
    private static string Hash(byte[] value) => Convert.ToHexString(SHA256.HashData(value)).ToLowerInvariant();
    private static bool HexKey(string? value) => value?.Length == 64 && value.All(char.IsAsciiHexDigitLower);
    internal sealed record Destination(string Service, string Relay, ServicePairing? Protected, Action? RequireCurrent = null, long? Generation = null);

    internal static ExtendedPairing ReadRecord(JsonElement record)
    {
        string[] required = ["Pubkey", "Wallet", "Secret", "PairingUri", "PairingQrCodeUrl"];
        if (record.ValueKind != JsonValueKind.Object) throw Refused();
        var present = new HashSet<string>(StringComparer.Ordinal);
        foreach (var member in record.EnumerateObject())
        {
            if (!present.Add(member.Name)) throw Refused();
            if (required.Contains(member.Name) && member.Value.ValueKind != JsonValueKind.String) throw Refused();
        }
        if (!required.All(present.Contains)) throw Refused();
        return record.Deserialize<ExtendedPairing>() ?? throw Refused();
    }

    internal static Destination Resolve(ExtendedPairing model, string activeSigner, JsonElement local, JsonElement cfg)
    {
        if (!HexKey(model.Pubkey) || !HexKey(model.Secret) || NostrPrivateKey.FromHex(model.Secret).DerivePublicKey().Hex != model.Pubkey ||
            model.Pubkey != activeSigner || !Uri.TryCreate(model.PairingUri, UriKind.Absolute, out var link) ||
            link.Scheme != "nostr+walletconnect" || link.UserInfo != "" || !link.IsDefaultPort || link.Fragment != "" ||
            (link.AbsolutePath != "/" && link.AbsolutePath != "") || !HexKey(link.Host)) throw Refused();
        var parameters = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string pair in link.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int split = pair.IndexOf('=');
            if (split < 1) throw Refused();
            string key = Uri.UnescapeDataString(pair[..split]);
            if (key is "secret" or "relay" && !parameters.TryAdd(key, Uri.UnescapeDataString(pair[(split + 1)..]))) throw Refused();
        }
        if (parameters.GetValueOrDefault("secret") != model.Secret || !parameters.TryGetValue("relay", out string? relay) ||
            link.Host != local.GetProperty("service").GetString() || relay != local.GetProperty("relay").GetString() ||
            !Uri.TryCreate(relay, UriKind.Absolute, out var endpoint) || endpoint.Scheme != "ws" ||
            endpoint.Host != "127.0.0.1" || endpoint.UserInfo != "" || endpoint.Fragment != "") throw Refused();
        bool required = local.GetProperty("requireProtectedGetInfo").GetBoolean();
        if (model.PqCapabilityRef is null)
        {
            if (required) throw Refused();
            return new(link.Host, relay, null);
        }
        string scope = local.GetProperty("scope").GetString()!;
        string reference = local.GetProperty("allowedReference").GetString()!;
        string issuerSpki = local.GetProperty("issuerSpki").GetString()!;
        var computed = Hash(ProfileJson.Strings("nextblock-nwc-pairing-reference-v1", ServicePairing.Profile,
            scope, link.Host, relay, issuerSpki));
        if (model.PqCapabilityRef != reference || computed != reference) throw Refused();
        byte[] der = Convert.FromBase64String(issuerSpki);
        if (der.Length > 2400 || Convert.ToBase64String(der) != issuerSpki || PublicKeyFactory.CreateKey(der) is not MLDsaPublicKeyParameters issuer ||
            !issuer.Parameters.Equals(MLDsaParameters.ml_dsa_65) ||
            !SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(issuer).GetDerEncoded().AsSpan().SequenceEqual(der))
            throw Refused();
        long lastObserved = 0;
        bool policySource = local.TryGetProperty("enrollmentSource", out var candidate);
        bool suppliedSource = cfg.TryGetProperty("enrollment", out var supplied);
        if (policySource == suppliedSource) throw Refused();
        if (suppliedSource) candidate = supplied;
        ServiceEnrollment.Verified Current()
        {
            lastObserved = Math.Max(lastObserved, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            return ServiceEnrollment.Resolve(candidate, local.GetProperty("checkpoint"), scope, link.Host, relay, issuer, lastObserved);
        }
        var initial = Current();
        if (cfg.TryGetProperty("pairing", out _) && ServicePairing.Read(cfg, link.Host, relay) != initial.Pins) throw Refused();
        void RequireCurrent()
        {
            if (Current().Digest != initial.Digest) throw Refused();
        }
        return new(link.Host, relay, initial.Pins, RequireCurrent, initial.Generation);
    }
}
