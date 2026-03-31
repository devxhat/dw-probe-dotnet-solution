using Microsoft.EntityFrameworkCore.Migrations;

namespace CrystalVault.Infrastructure.Persistence.Migrations;

/// <summary>
/// Initial database migration for CrystalVault.
/// Creates the VaultEntries and SealRecords tables in the RubyDb SQLite database.
/// </summary>
public partial class InitialCreate : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "VaultEntries",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Key = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                EncryptedValue = table.Column<byte[]>(type: "BLOB", nullable: false),
                CreatedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                ModifiedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                Version = table.Column<int>(type: "INTEGER", nullable: false, defaultValue: 1)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_VaultEntries", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "SealRecords",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                VaultEntryId = table.Column<Guid>(type: "TEXT", nullable: false),
                SealHash = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                SealedAt = table.Column<DateTime>(type: "TEXT", nullable: false),
                SealedBy = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_SealRecords", x => x.Id);
                table.ForeignKey(
                    name: "FK_SealRecords_VaultEntries_VaultEntryId",
                    column: x => x.VaultEntryId,
                    principalTable: "VaultEntries",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Restrict);
            });

        migrationBuilder.CreateIndex(
            name: "IX_VaultEntries_Key",
            table: "VaultEntries",
            column: "Key",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_SealRecords_VaultEntryId",
            table: "SealRecords",
            column: "VaultEntryId");
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(name: "SealRecords");
        migrationBuilder.DropTable(name: "VaultEntries");
    }
}
