using CrystalVault.Domain.Entities;

namespace CrystalVault.Domain.Interfaces;

/// <summary>
/// Repository interface for VaultEntry persistence operations.
/// Implemented by GarnetVaultRepository in the Infrastructure layer.
/// </summary>
public interface IVaultRepository
{
    Task<VaultEntry?> GetByIdAsync(Guid id);
    Task<VaultEntry?> GetByKeyAsync(string key);
    Task<IReadOnlyList<VaultEntry>> GetAllAsync();
    Task AddAsync(VaultEntry entry);
    Task UpdateAsync(VaultEntry entry);
    Task DeleteAsync(Guid id);
}
