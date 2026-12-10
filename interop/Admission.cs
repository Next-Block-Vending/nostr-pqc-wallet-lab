using System.Text;
using System.Text.Json;
using Nostr.PqcLab.Nip01;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Nostr.PqcLab.Protocol;

public sealed record PeerPolicy(string Sender, string SigningSpki, string Recipient, int Kind, string? RequestId);

public static class Admission
{
    private const string Profile = "nextblock-pilot-v1";

    // Policy comes from the receiving application, independently of the untrusted event.
    public static bool Accepts(JsonElement ev, PeerPolicy policy)
    {
        try
        {
            if (!ClientFrame.IsEvent(ev)) return false;
            var author = ev.GetProperty("pubkey").GetString();
            var kind = ev.GetProperty("kind").GetInt32();
            var time = ev.GetProperty("created_at").GetInt64();
            var tags = ev.GetProperty("tags").Deserialize<string[][]>();
            var content = ev.GetProperty("content").GetString();
            if (author != policy.Sender || kind != policy.Kind || kind is not (23194 or 23195) ||
                author is null || content is null || tags is null) return false;
            bool reply = kind == 23195;
            if (reply != (policy.RequestId is not null) || tags.Length != (reply ? 4 : 3) ||
                tags.Any(t => t is null || t.Length != 2 || t.Any(v => v is null)) ||
                !tags[0].SequenceEqual(["p", policy.Recipient]) || !tags[1].SequenceEqual(["encryption", Profile]) ||
                (reply && !tags[2].SequenceEqual(["e", policy.RequestId!])) || tags[^1][0] != "pq-sig")
                return false;
            if (!Nip01EventVerifier.VerifyIdAndSignature(ev.GetProperty("id").GetString()!, author, time, kind,
                    tags, content, ev.GetProperty("sig").GetString()!, out _)) return false;
            var payload = Convert.FromBase64String(content);
            if (payload.Length < 2 + 1568 + 24 + 16 || payload[0] != 1 || payload[1] != 1 ||
                Convert.ToBase64String(payload) != content) return false;
            var signature = Convert.FromBase64String(tags[^1][1]);
            if (signature.Length != 3309 || Convert.ToBase64String(signature) != tags[^1][1]) return false;
            var key = PublicKeyFactory.CreateKey(Convert.FromBase64String(policy.SigningSpki));
            if (key is not MLDsaPublicKeyParameters pq || !pq.Parameters.Equals(MLDsaParameters.ml_dsa_65))
                return false;
            var transcript = ProfileJson.Event(Profile, null, author, time, kind, tags[..^1], content);
            var verifier = SignerUtilities.GetSigner("ML-DSA-65");
            verifier.Init(false, pq);
            verifier.BlockUpdate(transcript, 0, transcript.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidOperationException
            or JsonException or OverflowException or IOException)
        {
            return false;
        }
    }
}
