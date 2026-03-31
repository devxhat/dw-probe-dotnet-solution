using CrystalVault.Domain.Entities;

namespace CrystalVault.Domain.Interfaces;

/// <summary>
/// Service interface for audit seal operations.
/// Seals provide tamper-evident audit trails for vault entries.
/// </summary>
public interface ISealService
{
    Task<SealRecord> CreateSealAsync(Guid vaultEntryId, string sealedBy);
    Task<SealRecord?> GetSealAsync(Guid sealId);
    Task<bool> VerifySealAsync(Guid sealId);
}
