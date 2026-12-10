using System.Security.Cryptography;
using Nostr.PqcLab.Protocol;
using Nostr.Client.Keys;
using Nostr.Client.Messages;
using Org.BouncyCastle.Utilities;

namespace Nostr.PqcLab.Messages;

internal sealed partial class Recipient
{
    internal NostrPrivateKey PackageKey()
    {
        var bytes = BigIntegers.AsUnsignedByteArray(32, ecSecret.D);
        try { return NostrPrivateKey.FromHex(Convert.ToHexString(bytes).ToLowerInvariant()); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal NostrEvent GetInfoRequest(ServicePairing pairing, NostrPrivateKey signer)
    {
        const string plaintext = """{"method":"get_info","params":{}}""";
        string content = EncryptContent(plaintext, pairing.Service, pairing.Kem);
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string[][] tags = [["p", pairing.Service], ["encryption", Profile]];
        var proof = SignPq(ProfileJson.Event(Profile, null, Pubkey, now, 23194, tags, content));
        return new NostrEvent { Kind = (NostrKind)23194, CreatedAt = DateTimeOffset.FromUnixTimeSeconds(now).UtcDateTime, Content = content,
            Tags = new NostrEventTags(NostrEventTag.Profile(pairing.Service), new NostrEventTag("encryption", Profile), new NostrEventTag("pq-sig", proof))
        }.Sign(signer);
    }
}
