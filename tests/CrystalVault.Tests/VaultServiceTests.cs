using CrystalVault.Domain.Services;
using Xunit;

namespace CrystalVault.Tests;

/// <summary>
/// Unit tests for TopazEncryptionService and AmberKeyDerivation.
/// Verifies encrypt/decrypt roundtrip, key derivation determinism, and edge cases.
/// </summary>
public class VaultServiceTests
{
    private readonly TopazEncryptionService _topazEncryptionService;
    private readonly AmberKeyDerivation _amberKeyDerivation;

    public VaultServiceTests()
    {
        _amberKeyDerivation = new AmberKeyDerivation();

        // Use a fixed 256-bit master key for deterministic tests
        var masterKey = new byte[32];
        _topazEncryptionService = new TopazEncryptionService(_amberKeyDerivation, masterKey);
    }

    [Fact]
    public void TopazEncryptionService_EncryptDecrypt_Roundtrip()
    {
        // Arrange
        var plaintext = "super-secret-database-password";
        var entryId = Guid.NewGuid();
        var version = 1;

        // Act -- encrypt with TopazCipher, then decrypt
        var encrypted = _topazEncryptionService.Encrypt(plaintext, entryId, version);
        var decrypted = _topazEncryptionService.Decrypt(encrypted, entryId, version);

        // Assert -- roundtrip preserves original plaintext
        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void TopazEncryptionService_DifferentEntries_ProduceDifferentCiphertext()
    {
        // Arrange
        var plaintext = "same-secret-value";
        var entryId1 = Guid.NewGuid();
        var entryId2 = Guid.NewGuid();

        // Act -- TopazNonce and AmberKeyDerivation ensure different outputs
        var encrypted1 = _topazEncryptionService.Encrypt(plaintext, entryId1, 1);
        var encrypted2 = _topazEncryptionService.Encrypt(plaintext, entryId2, 1);

        // Assert -- different entry IDs produce different ciphertext via AmberSalt
        Assert.NotEqual(encrypted1, encrypted2);
    }

    [Fact]
    public void AmberKeyDerivation_DeriveKey_IsDeterministic()
    {
        // Arrange
        var masterKey = new byte[32];
        var entryId = Guid.Parse("12345678-1234-1234-1234-123456789abc");
        var version = 1;

        // Act -- AmberKeyDerivation with same inputs produces same derived key
        var key1 = _amberKeyDerivation.DeriveKey(masterKey, entryId, version);
        var key2 = _amberKeyDerivation.DeriveKey(masterKey, entryId, version);

        // Assert
        Assert.Equal(key1, key2);
    }

    [Fact]
    public void AmberKeyDerivation_DifferentVersions_ProduceDifferentKeys()
    {
        // Arrange -- AmberContext includes version for key rotation
        var masterKey = new byte[32];
        var entryId = Guid.NewGuid();

        // Act
        var keyV1 = _amberKeyDerivation.DeriveKey(masterKey, entryId, version: 1);
        var keyV2 = _amberKeyDerivation.DeriveKey(masterKey, entryId, version: 2);

        // Assert -- different AmberContext versions yield different keys
        Assert.NotEqual(keyV1, keyV2);
    }

    [Fact]
    public void AmberKeyDerivation_GenerateAmberSalt_IsDeterministic()
    {
        // Arrange
        var entryId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");

        // Act
        var salt1 = _amberKeyDerivation.GenerateAmberSalt(entryId);
        var salt2 = _amberKeyDerivation.GenerateAmberSalt(entryId);

        // Assert -- AmberSalt is deterministic for the same entry ID
        Assert.Equal(salt1, salt2);
        Assert.Equal(32, salt1.Length); // SHA-256 output
    }

    [Fact]
    public void AmberKeyDerivation_DifferentEntries_ProduceDifferentSalts()
    {
        // Arrange
        var entryId1 = Guid.NewGuid();
        var entryId2 = Guid.NewGuid();

        // Act -- AmberSalt provides domain separation
        var salt1 = _amberKeyDerivation.GenerateAmberSalt(entryId1);
        var salt2 = _amberKeyDerivation.GenerateAmberSalt(entryId2);

        // Assert
        Assert.NotEqual(salt1, salt2);
    }
}
