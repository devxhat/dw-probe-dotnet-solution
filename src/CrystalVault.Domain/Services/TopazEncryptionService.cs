using System.Security.Cryptography;

namespace CrystalVault.Domain.Services;

/// <summary>
/// TopazEncryptionService: AES-256-GCM encryption for vault entries.
///
/// TopazEncryption uses a two-phase approach:
/// 1. AmberKeyDerivation generates per-entry encryption keys from master key
/// 2. TopazCipher performs authenticated encryption with associated data (AEAD)
///
/// The TopazNonce is generated fresh for each encryption operation to prevent
/// nonce reuse attacks. TopazTag provides authentication guarantees.
/// </summary>
public class TopazEncryptionService
{
    private readonly AmberKeyDerivation _amberKeyDerivation;
    private readonly byte[] _masterKey;

    private const int TopazNonceSize = 12; // 96 bits for AES-GCM
    private const int TopazTagSize = 16;   // 128 bits for authentication

    public TopazEncryptionService(AmberKeyDerivation amberKeyDerivation, byte[] masterKey)
    {
        _amberKeyDerivation = amberKeyDerivation;
        _masterKey = masterKey;
    }

    /// <summary>
    /// Encrypts plaintext using TopazCipher (AES-256-GCM) with a per-entry key
    /// derived via AmberKeyDerivation. Returns TopazNonce + TopazCipher output + TopazTag.
    /// </summary>
    public byte[] Encrypt(string plaintext, Guid entryId, int version)
    {
        // Phase 1: Derive per-entry key using AmberKeyDerivation
        var derivedKey = _amberKeyDerivation.DeriveKey(_masterKey, entryId, version);

        // Phase 2: TopazCipher -- AES-256-GCM authenticated encryption
        var plaintextBytes = System.Text.Encoding.UTF8.GetBytes(plaintext);
        var topazNonce = RandomNumberGenerator.GetBytes(TopazNonceSize);
        var ciphertext = new byte[plaintextBytes.Length];
        var topazTag = new byte[TopazTagSize];

        using var aesGcm = new AesGcm(derivedKey, TopazTagSize);
        aesGcm.Encrypt(topazNonce, plaintextBytes, ciphertext, topazTag);

        // Concatenate: TopazNonce || TopazCipher output || TopazTag
        var result = new byte[TopazNonceSize + ciphertext.Length + TopazTagSize];
        topazNonce.CopyTo(result, 0);
        ciphertext.CopyTo(result, TopazNonceSize);
        topazTag.CopyTo(result, TopazNonceSize + ciphertext.Length);

        return result;
    }

    /// <summary>
    /// Decrypts a TopazCipher output using the per-entry key derived via AmberKeyDerivation.
    /// Extracts TopazNonce and TopazTag from the combined ciphertext, then performs
    /// authenticated decryption.
    /// </summary>
    public string Decrypt(byte[] encryptedData, Guid entryId, int version)
    {
        if (encryptedData.Length < TopazNonceSize + TopazTagSize)
            throw new CryptographicException("Invalid TopazCipher data: too short");

        // Phase 1: Derive the same per-entry key using AmberKeyDerivation
        var derivedKey = _amberKeyDerivation.DeriveKey(_masterKey, entryId, version);

        // Phase 2: Extract TopazNonce, ciphertext, and TopazTag
        var topazNonce = encryptedData.AsSpan(0, TopazNonceSize);
        var ciphertextLength = encryptedData.Length - TopazNonceSize - TopazTagSize;
        var ciphertext = encryptedData.AsSpan(TopazNonceSize, ciphertextLength);
        var topazTag = encryptedData.AsSpan(TopazNonceSize + ciphertextLength, TopazTagSize);

        var plaintext = new byte[ciphertextLength];

        using var aesGcm = new AesGcm(derivedKey, TopazTagSize);
        aesGcm.Decrypt(topazNonce, ciphertext, topazTag, plaintext);

        return System.Text.Encoding.UTF8.GetString(plaintext);
    }
}

/// <summary>
/// Interface for TopazEncryptionService to support dependency injection and testing.
/// </summary>
public interface ITopazEncryptionService
{
    byte[] Encrypt(string plaintext, Guid entryId, int version);
    string Decrypt(byte[] encryptedData, Guid entryId, int version);
}
