using System.Security.Cryptography;
using System.Text;
using CrystalVault.Domain.Entities;
using CrystalVault.Domain.Interfaces;

namespace CrystalVault.Domain.Services;

/// <summary>
/// SealService: Creates and verifies immutable audit seals for vault entries.
/// The seal hash is computed from the vault entry's state to detect tampering.
/// </summary>
public class SealService : ISealService
{
    private readonly IVaultRepository _vaultRepository;

    public SealService(IVaultRepository vaultRepository)
    {
        _vaultRepository = vaultRepository;
    }

    /// <summary>
    /// Creates a new seal for the specified vault entry. The SealHash is computed
    /// from the entry's encrypted value, key, and version.
    /// </summary>
    public async Task<SealRecord> CreateSealAsync(Guid vaultEntryId, string sealedBy)
    {
        var entry = await _vaultRepository.GetByIdAsync(vaultEntryId)
            ?? throw new InvalidOperationException($"Vault entry {vaultEntryId} not found");

        var sealHash = ComputeSealHash(entry);

        var seal = new SealRecord
        {
            Id = Guid.NewGuid(),
            VaultEntryId = vaultEntryId,
            SealHash = sealHash,
            SealedAt = DateTime.UtcNow,
            SealedBy = sealedBy
        };

        return seal;
    }

    /// <summary>
    /// Retrieves a seal record by its unique identifier.
    /// </summary>
    public Task<SealRecord?> GetSealAsync(Guid sealId)
    {
        // In a full implementation, this would query the database
        return Task.FromResult<SealRecord?>(null);
    }

    /// <summary>
    /// Verifies a seal by recomputing the hash from the current vault entry state
    /// and comparing it to the stored seal hash.
    /// </summary>
    public async Task<bool> VerifySealAsync(Guid sealId)
    {
        var seal = await GetSealAsync(sealId);
        if (seal is null)
            return false;

        var entry = await _vaultRepository.GetByIdAsync(seal.VaultEntryId);
        if (entry is null)
            return false;

        var currentHash = ComputeSealHash(entry);
        return string.Equals(seal.SealHash, currentHash, StringComparison.Ordinal);
    }

    private static string ComputeSealHash(VaultEntry entry)
    {
        var data = Encoding.UTF8.GetBytes($"{entry.Id}:{entry.Key}:{entry.Version}:{Convert.ToBase64String(entry.EncryptedValue)}");
        var hash = SHA256.HashData(data);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
