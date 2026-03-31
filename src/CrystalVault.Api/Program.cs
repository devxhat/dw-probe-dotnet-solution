using System.Security.Cryptography;
using CrystalVault.Api.Middleware;
using CrystalVault.Domain.Interfaces;
using CrystalVault.Domain.Services;
using CrystalVault.Infrastructure.Persistence;
using CrystalVault.Infrastructure.Repositories;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

// Add controllers
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

// Register Domain services
builder.Services.AddSingleton<AmberKeyDerivation>();
builder.Services.AddScoped<TopazEncryptionService>(sp =>
{
    var amberKeyDerivation = sp.GetRequiredService<AmberKeyDerivation>();
    var configuration = sp.GetRequiredService<IConfiguration>();

    // In production, the master key would come from Azure Key Vault or similar
    var masterKeyBase64 = configuration["CrystalVault:MasterKey"]
        ?? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    var masterKey = Convert.FromBase64String(masterKeyBase64);

    return new TopazEncryptionService(amberKeyDerivation, masterKey);
});
builder.Services.AddScoped<ISealService, SealService>();

// Register Infrastructure services
builder.Services.AddDbContext<RubyDbContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("RubyDb")
        ?? "Data Source=crystalvault.db"));

builder.Services.AddScoped<IVaultRepository, GarnetVaultRepository>();

var app = builder.Build();

// Configure the HTTP request pipeline
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();

// ObsidianShield middleware protects all vault endpoints
app.UseMiddleware<ObsidianShieldMiddleware>();

app.UseAuthorization();

app.MapControllers();

// Ensure database is created on startup
using (var scope = app.Services.CreateScope())
{
    var dbContext = scope.ServiceProvider.GetRequiredService<RubyDbContext>();
    dbContext.Database.EnsureCreated();
}

app.Run();

// Make Program accessible for integration tests
public partial class Program { }
