namespace CrystalVault.Domain.Entities;

/// <summary>
/// SealRecord: Represents an immutable audit seal for a vault entry.
///
/// Seals provide tamper-evident proof that a vault entry existed in a particular
/// state at a specific point in time. Once created, a SealRecord cannot be modified.
/// The SealHash is computed from the vault entry's encrypted value, key, and version
/// to detect any unauthorized changes.
/// </summary>
public class SealRecord
{
    /// <summary>
    /// Unique identifier for this seal record.
    /// </summary>
    public Guid Id { get; set; }

    /// <summary>
    /// The vault entry this seal was created for.
    /// </summary>
    public Guid VaultEntryId { get; set; }

    /// <summary>
    /// SHA-256 hash computed from the vault entry state at sealing time.
    /// Used for integrity verification.
    /// </summary>
    public string SealHash { get; set; } = string.Empty;

    /// <summary>
    /// Timestamp when the seal was created. Immutable after creation.
    /// </summary>
    public DateTime SealedAt { get; set; }

    /// <summary>
    /// Identity of the user or system that created the seal.
    /// </summary>
    public string SealedBy { get; set; } = string.Empty;

    /// <summary>
    /// Navigation property to the associated vault entry.
    /// </summary>
    public VaultEntry? VaultEntry { get; set; }
}
