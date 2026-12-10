using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Nostr.PqcLab.Messages;

internal sealed partial class Recipient
{
    private const int KemBytes = 1568, NonceSize = 24, Header = 2 + KemBytes + NonceSize;
    private static readonly ECDomainParameters Domain = new(SecNamedCurves.GetByName("secp256k1"));
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly ECPrivateKeyParameters ecSecret;
    private readonly MLKemPrivateKeyParameters kemSecret;
    internal string Pubkey { get; }
    internal string KemPublic { get; }

    internal Recipient()
    {
        var rng = new SecureRandom();
        var ec = new ECKeyPairGenerator();
        ec.Init(new ECKeyGenerationParameters(Domain, rng));
        var ecPair = ec.GenerateKeyPair();
        ecSecret = (ECPrivateKeyParameters)ecPair.Private;
        var q = ((ECPublicKeyParameters)ecPair.Public).Q.Normalize();
        Pubkey = Convert.ToHexString(q.AffineXCoord.GetEncoded()).ToLowerInvariant();
        var kem = new MLKemKeyPairGenerator();
        kem.Init(new MLKemKeyGenerationParameters(rng, MLKemParameters.ml_kem_1024));
        var kemPair = kem.GenerateKeyPair();
        kemSecret = (MLKemPrivateKeyParameters)kemPair.Private;
        KemPublic = Convert.ToBase64String(((MLKemPublicKeyParameters)kemPair.Public).GetEncoded());
        var signer = new MLDsaKeyPairGenerator();
        signer.Init(new MLDsaKeyGenerationParameters(rng, MLDsaParameters.ml_dsa_65));
        var signingPair = signer.GenerateKeyPair();
        signingSecret = (MLDsaPrivateKeyParameters)signingPair.Private;
        SigningSpki = Convert.ToBase64String(Org.BouncyCastle.X509.SubjectPublicKeyInfoFactory
            .CreateSubjectPublicKeyInfo(signingPair.Public).GetDerEncoded());
    }

    private byte[] ConversationKey(string author)
    {
        // NIP-44 lifts the x-only sender public key to the even-y point before ECDH.
        var point = Domain.Curve.DecodePoint(Convert.FromHexString("02" + author));
        var ecdh = new ECDHBasicAgreement();
        ecdh.Init(ecSecret);
        var x = BigIntegers.AsUnsignedByteArray(32, ecdh.CalculateAgreement(new ECPublicKeyParameters(point, Domain)));
        try { return HKDF.Extract(HashAlgorithmName.SHA256, x, "nip44-v2"u8.ToArray()); }
        finally { CryptographicOperations.ZeroMemory(x); }
    }

    private static int PaddedLength(int length)
    {
        if (length <= 32) return 32;
        int chunk = Math.Max(32, (int)BitOperations.RoundUpToPowerOf2((uint)length) / 8);
        return ((length + chunk - 1) / chunk) * chunk;
    }

    internal string OpenContent(string payload, string author)
    {
        var packet = Convert.FromBase64String(payload);
        if (packet.Length < Header + 16 || packet[0] != 1 || packet[1] != 1)
            throw new FormatException("Unknown envelope");
        var kemCt = packet.AsSpan(2, KemBytes);
        var nonce = packet.AsSpan(2 + KemBytes, NonceSize);
        var sealedBody = packet.AsSpan(Header);
        var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_1024);
        decapsulator.Init(kemSecret);
        byte[] share = new byte[32];
        var padded = new byte[sealedBody.Length - 16];
        try
        {
            decapsulator.Decapsulate(kemCt, share);
            var cipher = EnvelopeCipher(false, author, Pubkey, share, kemCt, nonce);
            int offset = cipher.ProcessBytes(sealedBody, padded);
            int total = offset + cipher.DoFinal(padded.AsSpan(offset));
            if (total < 2) throw new FormatException("Missing length");
            int length = BinaryPrimitives.ReadUInt16BigEndian(padded);
            if (length == 0 || total != 2 + PaddedLength(length)) throw new FormatException("Invalid padding");
            return StrictUtf8.GetString(padded, 2, length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(share);
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    private XChaCha20Poly1305 EnvelopeCipher(bool encrypt, string author, string target, ReadOnlySpan<byte> share,
        ReadOnlySpan<byte> kemCt, ReadOnlySpan<byte> nonce)
    {
        byte[] ikm = new byte[64], key = new byte[32];
        var conversation = ConversationKey(encrypt ? target : author);
        try
        {
            share.CopyTo(ikm);
            conversation.CopyTo(ikm, 32);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, key.AsSpan(), ReadOnlySpan<byte>.Empty, "nip-pqc/v1/hybrid"u8);
            var prefix = Encoding.UTF8.GetBytes($"nip-pqc/v1/env:1:1:{author}:{target}:");
            byte[] aad = new byte[prefix.Length + KemBytes];
            prefix.CopyTo(aad, 0);
            kemCt.CopyTo(aad.AsSpan(prefix.Length));
            var cipher = new XChaCha20Poly1305();
            cipher.Init(encrypt, new AeadParameters(new KeyParameter(key), 128, nonce.ToArray(), aad));
            return cipher;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(conversation);
            CryptographicOperations.ZeroMemory(ikm);
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
