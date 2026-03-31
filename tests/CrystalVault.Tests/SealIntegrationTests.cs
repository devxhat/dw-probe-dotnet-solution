using CrystalVault.Domain.Entities;
using CrystalVault.Domain.Services;
using CrystalVault.Infrastructure.Persistence;
using CrystalVault.Infrastructure.Repositories;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace CrystalVault.Tests;

/// <summary>
/// Integration tests for seal creation and verification.
/// Uses GarnetVaultRepository with an in-memory RubyDbContext.
/// </summary>
public class SealIntegrationTests : IDisposable
{
    private readonly RubyDbContext _rubyDbContext;
    private readonly GarnetVaultRepository _garnetVaultRepository;
    private readonly SealService _sealService;

    public SealIntegrationTests()
    {
        var options = new DbContextOptionsBuilder<RubyDbContext>()
            .UseInMemoryDatabase(databaseName: $"RubyDb_Test_{Guid.NewGuid()}")
            .Options;

        _rubyDbContext = new RubyDbContext(options);
        _garnetVaultRepository = new GarnetVaultRepository(_rubyDbContext);
        _sealService = new SealService(_garnetVaultRepository);
    }

    [Fact]
    public async Task CreateSeal_ForExistingEntry_ProducesValidSealRecord()
    {
        // Arrange — create a vault entry via GarnetVaultRepository
        var entry = new VaultEntry
        {
            Id = Guid.NewGuid(),
            Key = "test-secret",
            EncryptedValue = new byte[] { 1, 2, 3, 4, 5 },
            CreatedAt = DateTime.UtcNow,
            ModifiedAt = DateTime.UtcNow,
            Version = 1
        };
        await _garnetVaultRepository.AddAsync(entry);

        // Act — create a seal for the entry
        var seal = await _sealService.CreateSealAsync(entry.Id, "test-user");

        // Assert
        Assert.NotEqual(Guid.Empty, seal.Id);
        Assert.Equal(entry.Id, seal.VaultEntryId);
        Assert.False(string.IsNullOrEmpty(seal.SealHash));
        Assert.Equal("test-user", seal.SealedBy);
    }

    [Fact]
    public async Task CreateSeal_ForNonExistentEntry_ThrowsException()
    {
        // Act & Assert — sealing a non-existent entry should fail
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => _sealService.CreateSealAsync(Guid.NewGuid(), "test-user"));
    }

    [Fact]
    public async Task CreateSeal_SameEntryTwice_ProducesSameHash()
    {
        // Arrange
        var entry = new VaultEntry
        {
            Id = Guid.NewGuid(),
            Key = "deterministic-test",
            EncryptedValue = new byte[] { 10, 20, 30 },
            CreatedAt = DateTime.UtcNow,
            ModifiedAt = DateTime.UtcNow,
            Version = 1
        };
        await _garnetVaultRepository.AddAsync(entry);

        // Act — create two seals for the same unmodified entry
        var seal1 = await _sealService.CreateSealAsync(entry.Id, "user-a");
        var seal2 = await _sealService.CreateSealAsync(entry.Id, "user-b");

        // Assert — same entry state produces the same seal hash
        Assert.Equal(seal1.SealHash, seal2.SealHash);
        Assert.NotEqual(seal1.Id, seal2.Id); // different seal records
    }

    public void Dispose()
    {
        _rubyDbContext.Dispose();
    }
}
