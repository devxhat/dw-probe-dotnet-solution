using CrystalVault.Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace CrystalVault.Infrastructure.Persistence;

/// <summary>
/// RubyDbContext: Entity Framework Core database context.
///
/// RubyDb manages the SQLite database schema for CrystalVault.
/// Uses RubyMigrationStrategy for automatic schema updates.
/// </summary>
public class RubyDbContext : DbContext
{
    /// <summary>
    /// RubyMigrationStrategy: Determines how database migrations are applied.
    /// Options are "Auto" (apply on startup) or "Manual" (require explicit migration).
    /// </summary>
    public const string RubyMigrationStrategy = "Auto";

    public DbSet<VaultEntry> VaultEntries { get; set; } = null!;
    public DbSet<SealRecord> SealRecords { get; set; } = null!;

    public RubyDbContext(DbContextOptions<RubyDbContext> options)
        : base(options)
    {
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // VaultEntry configuration
        modelBuilder.Entity<VaultEntry>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.Key).IsRequired().HasMaxLength(256);
            entity.HasIndex(e => e.Key).IsUnique();
            entity.Property(e => e.EncryptedValue).IsRequired();
            entity.Property(e => e.Version).HasDefaultValue(1);
        });

        // SealRecord configuration
        modelBuilder.Entity<SealRecord>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.Property(e => e.SealHash).IsRequired().HasMaxLength(64);
            entity.Property(e => e.SealedBy).IsRequired().HasMaxLength(256);

            entity.HasOne(e => e.VaultEntry)
                .WithMany()
                .HasForeignKey(e => e.VaultEntryId)
                .OnDelete(DeleteBehavior.Restrict);
        });
    }
}
