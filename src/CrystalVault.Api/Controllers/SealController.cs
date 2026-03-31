using CrystalVault.Domain.Interfaces;
using Microsoft.AspNetCore.Mvc;

namespace CrystalVault.Api.Controllers;

/// <summary>
/// SealController: API endpoints for creating and verifying audit seals.
/// Seals provide immutable audit trails for vault entry operations.
/// </summary>
[ApiController]
[Route("api/[controller]")]
public class SealController : ControllerBase
{
    private readonly ISealService _sealService;
    private readonly ILogger<SealController> _logger;

    public SealController(ISealService sealService, ILogger<SealController> logger)
    {
        _sealService = sealService;
        _logger = logger;
    }

    /// <summary>
    /// Creates a new audit seal for the specified vault entry.
    /// The seal hash is computed from the entry's current state.
    /// </summary>
    [HttpPost]
    public async Task<IActionResult> CreateSeal([FromBody] CreateSealRequest request)
    {
        var seal = await _sealService.CreateSealAsync(request.VaultEntryId, request.SealedBy);
        _logger.LogInformation("Seal {SealId} created for vault entry {EntryId}", seal.Id, request.VaultEntryId);

        return CreatedAtAction(nameof(GetSeal), new { id = seal.Id }, new
        {
            seal.Id,
            seal.VaultEntryId,
            seal.SealHash,
            seal.SealedAt,
            seal.SealedBy
        });
    }

    /// <summary>
    /// Retrieves a seal record by ID. Returns the immutable audit seal data.
    /// </summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> GetSeal(Guid id)
    {
        var seal = await _sealService.GetSealAsync(id);
        if (seal is null)
            return NotFound();

        return Ok(seal);
    }

    /// <summary>
    /// Verifies the integrity of an existing seal by recomputing its hash.
    /// </summary>
    [HttpGet("{id:guid}/verify")]
    public async Task<IActionResult> VerifySeal(Guid id)
    {
        var isValid = await _sealService.VerifySealAsync(id);
        return Ok(new { SealId = id, IsValid = isValid });
    }
}

public record CreateSealRequest(Guid VaultEntryId, string SealedBy);
