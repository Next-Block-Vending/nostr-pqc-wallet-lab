using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;

namespace Nostr.PqcLab.Messages;

internal sealed partial class Recipient
{
    internal const int StoredKeyBytes = 128;

    internal byte[] SerializeKeys()
    {
        byte[] scalar = BigIntegers.AsUnsignedByteArray(32, ecSecret.D);
        byte[] signing = signingSecret.GetSeed(), kem = kemSecret.GetSeed();
        try
        {
            if (signing?.Length != 32 || kem?.Length != 64) throw new CryptographicException("Incompatible key format");
            byte[] result = new byte[StoredKeyBytes];
            scalar.CopyTo(result, 0); signing.CopyTo(result, 32); kem.CopyTo(result, 64);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scalar);
            if (signing is not null) CryptographicOperations.ZeroMemory(signing);
            if (kem is not null) CryptographicOperations.ZeroMemory(kem);
        }
    }

    internal Recipient(byte[] plaintext)
    {
        if (plaintext.Length != StoredKeyBytes) throw new CryptographicException("Invalid key format");
        byte[] signing = plaintext[32..64], kem = plaintext[64..128];
        bool providerOwnsSigningSeed = false;
        try
        {
            var scalar = new Org.BouncyCastle.Math.BigInteger(1, plaintext, 0, 32);
            ecSecret = new ECPrivateKeyParameters(scalar, Domain);
            Pubkey = Convert.ToHexString(Domain.G.Multiply(scalar).Normalize().AffineXCoord.GetEncoded()).ToLowerInvariant();
            signingSecret = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, signing);
            // Bouncy Castle 2.7 retains this seed array with the restored ML-DSA private key.
            providerOwnsSigningSeed = true;
            kemSecret = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_1024, kem);
            SigningSpki = Convert.ToBase64String(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(signingSecret.GetPublicKey()).GetDerEncoded());
            KemPublic = Convert.ToBase64String(kemSecret.GetPublicKeyEncoded());
        }
        finally
        {
            if (!providerOwnsSigningSeed) CryptographicOperations.ZeroMemory(signing);
            CryptographicOperations.ZeroMemory(kem);
        }
    }
}
