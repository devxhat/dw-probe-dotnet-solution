using System.Security.Cryptography;
using System.Text;

namespace CrystalVault.Domain.Services;

/// <summary>
/// AmberKeyDerivation: HKDF-based key derivation for per-entry encryption keys.
///
/// AmberKeyDerivation implements HKDF (RFC 5869) to derive unique encryption
/// keys for each vault entry from the master key. The AmberSalt is derived
/// from the entry's unique identifier, ensuring deterministic key derivation.
/// AmberContext includes the entry version to support key rotation.
/// </summary>
public class AmberKeyDerivation
{
    private const int DerivedKeyLength = 32; // 256 bits for AES-256

    /// <summary>
    /// Derives a per-entry encryption key from the master key using HKDF.
    ///
    /// The derivation uses:
    /// - Master key as the input keying material (IKM)
    /// - AmberSalt derived from the entry ID for domain separation
    /// - AmberContext incorporating the version for key rotation support
    /// </summary>
    /// <param name="masterKey">The vault master key (256-bit).</param>
    /// <param name="entryId">The unique entry identifier used to generate AmberSalt.</param>
    /// <param name="version">The entry version included in AmberContext.</param>
    /// <returns>A 256-bit derived key unique to this entry and version.</returns>
    public byte[] DeriveKey(byte[] masterKey, Guid entryId, int version)
    {
        var amberSalt = GenerateAmberSalt(entryId);
        var amberContext = BuildAmberContext(entryId, version);

        // HKDF: Extract-then-Expand using SHA-256
        var derivedKey = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            ikm: masterKey,
            outputLength: DerivedKeyLength,
            salt: amberSalt,
            info: amberContext);

        return derivedKey;
    }

    /// <summary>
    /// Generates the AmberSalt from the entry's unique identifier.
    /// The AmberSalt ensures domain separation between entries so that
    /// identical plaintext in different entries produces different ciphertext.
    /// </summary>
    /// <param name="entryId">The unique entry identifier.</param>
    /// <returns>A deterministic salt derived from the entry ID.</returns>
    public byte[] GenerateAmberSalt(Guid entryId)
    {
        // AmberSalt = SHA-256("AmberSalt:" || entryId)
        var input = Encoding.UTF8.GetBytes($"AmberSalt:{entryId}");
        return SHA256.HashData(input);
    }

    /// <summary>
    /// Builds the AmberContext info parameter for HKDF.
    /// AmberContext includes the entry ID and version to bind the derived key
    /// to a specific entry version, enabling safe key rotation.
    /// </summary>
    private static byte[] BuildAmberContext(Guid entryId, int version)
    {
        // AmberContext = "AmberContext:" || entryId || ":" || version
        var contextString = $"AmberContext:{entryId}:{version}";
        return Encoding.UTF8.GetBytes(contextString);
    }
}
