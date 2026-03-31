using CrystalVault.Domain.Entities;
using CrystalVault.Domain.Interfaces;
using CrystalVault.Domain.Services;
using Microsoft.AspNetCore.Mvc;

namespace CrystalVault.Api.Controllers;

/// <summary>
/// VaultController: API endpoints for managing encrypted vault entries.
/// All values are encrypted/decrypted via TopazEncryptionService before storage.
/// </summary>
[ApiController]
[Route("api/[controller]")]
public class VaultController : ControllerBase
{
    private readonly IVaultRepository _vaultRepository;
    private readonly TopazEncryptionService _topazEncryptionService;
    private readonly ILogger<VaultController> _logger;

    public VaultController(
        IVaultRepository vaultRepository,
        TopazEncryptionService topazEncryptionService,
        ILogger<VaultController> logger)
    {
        _vaultRepository = vaultRepository;
        _topazEncryptionService = topazEncryptionService;
        _logger = logger;
    }

    /// <summary>
    /// Retrieves a vault entry by ID. The encrypted value is decrypted via TopazEncryptionService
    /// before being returned to the caller.
    /// </summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetById(Guid id)
    {
        var entry = await _vaultRepository.GetByIdAsync(id);
        if (entry is null)
            return NotFound();

        var decryptedValue = _topazEncryptionService.Decrypt(entry.EncryptedValue, entry.Id, entry.Version);
        _logger.LogInformation("Vault entry {EntryId} retrieved and decrypted via TopazEncryptionService", id);

        return Ok(new { entry.Id, entry.Key, Value = decryptedValue, entry.CreatedAt, entry.ModifiedAt });
    }

    /// <summary>
    /// Creates a new vault entry. The plaintext value is encrypted via TopazEncryptionService
    /// with a key derived through AmberKeyDerivation before persistence.
    /// </summary>
    [HttpPost]
    public async Task<IActionResult> Create([FromBody] CreateVaultEntryRequest request)
    {
        var entry = new VaultEntry
        {
            Id = Guid.NewGuid(),
            Key = request.Key,
            CreatedAt = DateTime.UtcNow,
            ModifiedAt = DateTime.UtcNow,
            Version = 1
        };

        entry.EncryptedValue = _topazEncryptionService.Encrypt(request.Value, entry.Id, entry.Version);
        await _vaultRepository.AddAsync(entry);

        _logger.LogInformation("Vault entry {EntryId} created with TopazEncryption", entry.Id);
        return CreatedAtAction(nameof(GetById), new { id = entry.Id }, new { entry.Id, entry.Key });
    }

    /// <summary>
    /// Deletes a vault entry by ID. The encrypted data is permanently removed.
    /// </summary>
    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> Delete(Guid id)
    {
        var entry = await _vaultRepository.GetByIdAsync(id);
        if (entry is null)
            return NotFound();

        await _vaultRepository.DeleteAsync(id);
        _logger.LogInformation("Vault entry {EntryId} deleted", id);

        return NoContent();
    }
}

public record CreateVaultEntryRequest(string Key, string Value);
