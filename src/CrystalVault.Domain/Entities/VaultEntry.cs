namespace CrystalVault.Domain.Entities;

/// <summary>
/// VaultEntry: Represents a single encrypted secret stored in the vault.
///
/// Each entry's value is encrypted using TopazEncryptionService with a per-entry
/// key derived through AmberKeyDerivation. The Version field supports key rotation:
/// when an entry is re-encrypted, the version is incremented and AmberKeyDerivation
/// generates a new derived key based on the updated version.
/// </summary>
public class VaultEntry
{
    /// <summary>
    /// Unique identifier for this vault entry.
    /// </summary>
    public Guid Id { get; set; }

    /// <summary>
    /// Human-readable key name for the secret (e.g., "database-password").
    /// Must be unique within the vault.
    /// </summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>
    /// The encrypted value, produced by TopazEncryptionService.
    /// Contains the TopazCipher output concatenated with TopazNonce and TopazTag.
    /// </summary>
    public byte[] EncryptedValue { get; set; } = Array.Empty<byte>();

    /// <summary>
    /// Timestamp when the entry was first created.
    /// </summary>
    public DateTime CreatedAt { get; set; }

    /// <summary>
    /// Timestamp of the most recent modification (including re-encryption).
    /// </summary>
    public DateTime ModifiedAt { get; set; }

    /// <summary>
    /// Entry version, incremented on each re-encryption. Used by AmberKeyDerivation
    /// to derive version-specific encryption keys via AmberContext.
    /// </summary>
    public int Version { get; set; } = 1;
}
