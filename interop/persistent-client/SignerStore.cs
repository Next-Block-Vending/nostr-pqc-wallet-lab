using System.Security.Cryptography;
using Nostr.PqcLab.Messages;

internal static class SignerStore
{
    private static ReadOnlySpan<byte> Header => "NBKS0001"u8;
    private const int NonceBytes = 12, TagBytes = 16;
    private static AesGcm Cipher(byte[] key) => key.Length == 32 ? new AesGcm(key, TagBytes) : throw new ArgumentException("Expected a 256-bit key");

    private static FileStream Lock(string path) => new(path + ".lock", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

    private static byte[] AssociatedData(byte[] slot)
    {
        if (slot.Length != 32) throw new ArgumentException("Invalid store identifier");
        return [..Header, ..slot];
    }

    internal static Recipient Create(string path, byte[] slot, byte[] wrappingKey)
    {
        using var guard = Lock(path);
        if (File.Exists(path)) throw new IOException("Identity already exists");
        var peer = new Recipient();
        byte[] material = peer.SerializeKeys();
        try { Write(path, slot, wrappingKey, material, replace: false); }
        finally { CryptographicOperations.ZeroMemory(material); }
        return peer;
    }

    internal static Recipient Open(string path, byte[] slot, byte[] wrappingKey, byte[]? replacement = null)
    {
        using var guard = Lock(path);
        using var cipher = Cipher(wrappingKey);
        byte[] packet = new byte[Header.Length + NonceBytes + Recipient.StoredKeyBytes + TagBytes];
        using (var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (input.Length != packet.Length) throw new InvalidDataException("Invalid store size");
            input.ReadExactly(packet);
        }
        if (!packet.AsSpan(0, Header.Length).SequenceEqual(Header)) throw new InvalidDataException("Invalid store header");
        byte[] material = new byte[Recipient.StoredKeyBytes];
        try
        {
            cipher.Decrypt(packet.AsSpan(Header.Length, NonceBytes), packet.AsSpan(Header.Length + NonceBytes, material.Length),
                packet.AsSpan(packet.Length - TagBytes), material, AssociatedData(slot));
            var peer = new Recipient(material);
            if (replacement is not null)
            {
                if (CryptographicOperations.FixedTimeEquals(wrappingKey, replacement)) throw new ArgumentException("Expected a fresh wrapping key");
                Write(path, slot, replacement, material, replace: true);
            }
            return peer;
        }
        finally { CryptographicOperations.ZeroMemory(material); }
    }

    private static void Write(string path, byte[] slot, byte[] key, byte[] material, bool replace)
    {
        using var cipher = Cipher(key);
        byte[] packet = new byte[Header.Length + NonceBytes + material.Length + TagBytes];
        Header.CopyTo(packet);
        var nonce = packet.AsSpan(Header.Length, NonceBytes);
        RandomNumberGenerator.Fill(nonce);
        cipher.Encrypt(nonce, material, packet.AsSpan(Header.Length + NonceBytes, material.Length),
            packet.AsSpan(packet.Length - TagBytes), AssociatedData(slot));
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var output = new FileStream(temporary, options)) { output.Write(packet); output.Flush(flushToDisk: true); }
            File.Move(temporary, path, overwrite: replace);
        }
        finally { File.Delete(temporary); }
    }
}
