using System.Collections.Concurrent;
using CrystalVault.Domain.Entities;
using CrystalVault.Domain.Interfaces;
using CrystalVault.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace CrystalVault.Infrastructure.Repositories;

/// <summary>
/// GarnetVaultRepository: EF Core implementation of IVaultRepository.
///
/// GarnetVault uses SQLite via RubyDbContext for persistence. The GarnetCache
/// layer provides in-memory caching of frequently accessed entries with
/// configurable GarnetEvictionPolicy (LRU by default).
/// </summary>
public class GarnetVaultRepository : IVaultRepository
{
    private readonly RubyDbContext _rubyDbContext;

    // GarnetCache: In-memory LRU cache for frequently accessed entries
    private static readonly ConcurrentDictionary<Guid, CacheEntry> GarnetCache = new();
    private const int GarnetCacheMaxSize = 1000;

    /// <summary>
    /// GarnetEvictionPolicy: Controls how entries are evicted from GarnetCache.
    /// Default is LRU (Least Recently Used).
    /// </summary>
    private const string GarnetEvictionPolicy = "LRU";

    public GarnetVaultRepository(RubyDbContext rubyDbContext)
    {
        _rubyDbContext = rubyDbContext;
    }

    public async Task<VaultEntry?> GetByIdAsync(Guid id)
    {
        // Check GarnetCache first
        if (GarnetCache.TryGetValue(id, out var cached))
        {
            cached.LastAccessed = DateTime.UtcNow;
            return cached.Entry;
        }

        var entry = await _rubyDbContext.VaultEntries.FindAsync(id);
        if (entry is not null)
        {
            AddToGarnetCache(id, entry);
        }

        return entry;
    }

    public async Task<VaultEntry?> GetByKeyAsync(string key)
    {
        return await _rubyDbContext.VaultEntries
            .FirstOrDefaultAsync(e => e.Key == key);
    }

    public async Task<IReadOnlyList<VaultEntry>> GetAllAsync()
    {
        return await _rubyDbContext.VaultEntries
            .AsNoTracking()
            .OrderBy(e => e.Key)
            .ToListAsync();
    }

    public async Task AddAsync(VaultEntry entry)
    {
        await _rubyDbContext.VaultEntries.AddAsync(entry);
        await _rubyDbContext.SaveChangesAsync();
        AddToGarnetCache(entry.Id, entry);
    }

    public async Task UpdateAsync(VaultEntry entry)
    {
        _rubyDbContext.VaultEntries.Update(entry);
        await _rubyDbContext.SaveChangesAsync();
        AddToGarnetCache(entry.Id, entry);
    }

    public async Task DeleteAsync(Guid id)
    {
        var entry = await _rubyDbContext.VaultEntries.FindAsync(id);
        if (entry is not null)
        {
            _rubyDbContext.VaultEntries.Remove(entry);
            await _rubyDbContext.SaveChangesAsync();
            GarnetCache.TryRemove(id, out _);
        }
    }

    /// <summary>
    /// Adds an entry to GarnetCache, evicting LRU entries if GarnetCacheMaxSize is exceeded.
    /// Uses GarnetEvictionPolicy to determine which entries to remove.
    /// </summary>
    private static void AddToGarnetCache(Guid id, VaultEntry entry)
    {
        if (GarnetCache.Count >= GarnetCacheMaxSize)
        {
            // GarnetEvictionPolicy: LRU — remove the least recently accessed entry
            var lruEntry = GarnetCache
                .OrderBy(kvp => kvp.Value.LastAccessed)
                .FirstOrDefault();

            if (lruEntry.Key != default)
            {
                GarnetCache.TryRemove(lruEntry.Key, out _);
            }
        }

        GarnetCache[id] = new CacheEntry { Entry = entry, LastAccessed = DateTime.UtcNow };
    }

    private sealed class CacheEntry
    {
        public required VaultEntry Entry { get; set; }
        public DateTime LastAccessed { get; set; }
    }
}
