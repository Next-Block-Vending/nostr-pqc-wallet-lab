using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using NBitcoin.Secp256k1;
using Nostr.PqcLab.Nip01;
using Nostr.PqcLab.Protocol;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Nostr.PqcLab.Messages;

internal sealed partial class Recipient
{
    private const string Profile = "nextblock-pilot-v1";
    private static readonly JsonSerializerOptions Wire = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private readonly MLDsaPrivateKeyParameters signingSecret;
    internal string SigningSpki { get; }

    private string EncryptContent(string plaintext, string target, string kemPublic)
    {
        int length = StrictUtf8.GetByteCount(plaintext);
        if (length is < 1 or > ushort.MaxValue) throw new ArgumentException("Reply length outside envelope profile");
        var padded = new byte[2 + PaddedLength(length)];
        var packet = new byte[Header + padded.Length + 16];
        packet[0] = 1;
        packet[1] = 1;
        var kemCt = packet.AsSpan(2, KemBytes);
        var nonce = packet.AsSpan(2 + KemBytes, NonceSize);
        var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_1024);
        encapsulator.Init(MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_1024, Convert.FromBase64String(kemPublic)));
        byte[] share = new byte[32];
        try
        {
            BinaryPrimitives.WriteUInt16BigEndian(padded, checked((ushort)length));
            StrictUtf8.GetBytes(plaintext, padded.AsSpan(2));
            encapsulator.Encapsulate(kemCt, share);
            RandomNumberGenerator.Fill(nonce);
            var cipher = EnvelopeCipher(true, Pubkey, target, share, kemCt, nonce);
            int count = cipher.ProcessBytes(padded, packet.AsSpan(Header));
            count += cipher.DoFinal(packet.AsSpan(Header + count));
            if (count != packet.Length - Header) throw new CryptographicException("Unexpected ciphertext size");
            return Convert.ToBase64String(packet);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(share);
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    internal JsonElement SealReply(string plaintext, string target, string recipientKem, string requestId)
    {
        var content = EncryptContent(plaintext, target, recipientKem);
        string[][] headers = [["p", target], ["encryption", Profile], ["e", requestId]];
        return SignedEvent(Profile, 23195, headers, content);
    }

    internal JsonElement AnswerChallenge(string challenge, string audience, string scope)
    {
        const string authProfile = "nextblock-pilot-auth-v1";
        if (challenge.Length != 64 || challenge.Any(c => !char.IsAsciiHexDigitLower(c)))
            throw new InvalidDataException("Invalid relay challenge");
        string[][] headers = [["relay", audience], ["challenge", challenge], ["scope", scope], ["auth-profile", authProfile]];
        return SignedEvent(authProfile, 22242, headers, "");
    }

    private string SignPq(byte[] transcript)
    {
        var signer = SignerUtilities.GetSigner("ML-DSA-65");
        signer.Init(true, new ParametersWithRandom(signingSecret, new SecureRandom()));
        signer.BlockUpdate(transcript, 0, transcript.Length);
        return Convert.ToBase64String(signer.GenerateSignature());
    }

    private JsonElement SignedEvent(string domain, int kind, string[][] headers, string content)
    {
        long createdAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var transcript = ProfileJson.Event(domain, null, Pubkey, createdAt, kind, headers, content);
        string[][] tags = [..headers, ["pq-sig", SignPq(transcript)]];
        var id = Nip01EventVerifier.ComputeEventId(Pubkey, createdAt, kind, tags, content);
        var scalar = BigIntegers.AsUnsignedByteArray(32, ecSecret.D);
        try
        {
            if (!ECPrivKey.TryCreate(scalar, out var key)) throw new CryptographicException("Invalid signing key");
            using (key)
            {
                var sig = Convert.ToHexString(key.SignBIP340(Convert.FromHexString(id), RandomNumberGenerator.GetBytes(32)).ToBytes()).ToLowerInvariant();
                var ev = JsonSerializer.SerializeToElement(new { id, pubkey = Pubkey, created_at = createdAt, kind, tags, content, sig }, Wire);
                if (Encoding.UTF8.GetByteCount(ev.GetRawText()) > 32768) throw new ArgumentException("Event exceeds relay budget");
                return ev;
            }
        }
        finally { CryptographicOperations.ZeroMemory(scalar); }
    }
}
