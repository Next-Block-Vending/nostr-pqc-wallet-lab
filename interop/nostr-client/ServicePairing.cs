using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Nostr.PqcLab.Nip01;
using Nostr.Client.Messages;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

internal sealed record ServicePairing(string Service, string Relay, string Scope, string SigningSpki, string Kem)
{
    internal const string Profile = "nextblock-pilot-v1";
    private const string Domain = "nextblock-nwc-get-info-service-offer-v1";
    internal static ServicePairing Read(JsonElement config, string service, string relay)
    {
        var pins = config.GetProperty("pairing");
        if (pins.GetProperty("scheme").GetString() != Profile || pins.GetProperty("service").GetString() != service ||
            pins.GetProperty("relay").GetString() != relay) throw new InvalidDataException("Pairing refused");
        var scope = pins.GetProperty("scope").GetString()!;
        if (scope.Length is 0 or > 96) throw new InvalidDataException("Pairing scope refused");
        var p = new ServicePairing(service, relay, scope, pins.GetProperty("signingSpki").GetString()!, pins.GetProperty("kem").GetString()!);
        p.ValidateKeys();
        return p;
    }
    internal void ValidateKeys() { _ = SigningKey(); _ = KemHash(); }

    private string KemHash()
    {
        var raw = Convert.FromBase64String(Kem);
        if (raw.Length != 1568 || Convert.ToBase64String(raw) != Kem) throw new InvalidDataException("Invalid KEM pin");
        return Convert.ToHexString(SHA256.HashData(raw)).ToLowerInvariant();
    }
    private MLDsaPublicKeyParameters SigningKey()
    {
        var der = Convert.FromBase64String(SigningSpki);
        if (der.Length > 2400 || Convert.ToBase64String(der) != SigningSpki ||
            PublicKeyFactory.CreateKey(der) is not MLDsaPublicKeyParameters key || !key.Parameters.Equals(MLDsaParameters.ml_dsa_65) ||
            !SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(key).GetDerEncoded().AsSpan().SequenceEqual(der))
            throw new InvalidDataException("Invalid signing pin");
        return key;
    }

    internal readonly record struct OfferWindow(long CreatedAt, long ExpiresAt)
    {
        internal void RequireCurrent(long epoch)
        {
            if (epoch < CreatedAt || epoch >= ExpiresAt) throw new InvalidDataException("Service offer outside validity window");
        }
    }

    internal OfferWindow VerifyOffer(NostrEvent e, long now)
    {
        PackageWire.VerifyOuter(e, Service, 13194);
        var tags = e.Tags!.Select(t => new[] { t.TagIdentifier }.Concat(t.AdditionalData).ToArray()).ToArray();
        if (tags.Length == 0 || e.Content?.Split(' ').Contains("get_info") != true ||
            tags.Count(t => t[0] is "nextblock-nwc-service-cap" or "nextblock-nwc-cap") != 1) throw new InvalidDataException("Missing offer");
        var proof = tags[^1];
        long created = new DateTimeOffset(e.CreatedAt!.Value.ToUniversalTime()).ToUnixTimeSeconds();
        if (proof.Length != 7 || proof[0] != "nextblock-nwc-service-cap" || proof[1] != Profile || proof[2] != Scope ||
            proof[3] != Relay || proof[4] != KemHash() || !long.TryParse(proof[5], NumberStyles.None, CultureInfo.InvariantCulture, out var expiry) ||
            expiry.ToString(CultureInfo.InvariantCulture) != proof[5] || expiry <= created ||
            expiry - created > 120 || proof[6].Length != 4412) throw new InvalidDataException("Mismatched service offer");
        var window = new OfferWindow(created, expiry);
        window.RequireCurrent(now);
        var message = new StringBuilder("[");
        foreach (var s in new[] { Domain, Profile, Scope, Relay, proof[4] }) { Nip01Json.AppendString(message, s); message.Append(','); }
        message.Append(proof[5]).Append(','); Nip01Json.AppendString(message, Service);
        message.Append(",13194,").Append(created.ToString(CultureInfo.InvariantCulture)).Append(',');
        Nip01Json.AppendTags(message, tags[..^1]); message.Append(','); Nip01Json.AppendString(message, e.Content);
        var bytes = new UTF8Encoding(false, true).GetBytes(message.Append(']').ToString());
        var signature = Convert.FromBase64String(proof[6]);
        if (signature.Length != 3309 || Convert.ToBase64String(signature) != proof[6]) throw new InvalidDataException("Invalid proof encoding");
        var verifier = SignerUtilities.GetSigner("ML-DSA-65");
        verifier.Init(false, SigningKey());
        verifier.BlockUpdate(bytes, 0, bytes.Length);
        if (!verifier.VerifySignature(signature)) throw new InvalidDataException("Service proof refused");
        return window;
    }
}
