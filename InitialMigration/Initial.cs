using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

[DbContext(typeof(NotesDb))]
[Migration("20261218080000_Initial")]
public class Initial : Migration
{
    protected override void Up(MigrationBuilder b)
    {
        b.CreateTable("Users", t => new
        {
            Id = t.Column<int>(nullable: false).Annotation("Sqlite:Autoincrement", true),
            Email = t.Column<string>(nullable: false),
            PasswordHash = t.Column<string>(nullable: false)
        }, constraints: t => t.PrimaryKey("PK_Users", x => x.Id));
        b.CreateIndex("IX_Users_Email", "Users", "Email", unique: true);
        b.CreateTable("Notes", t => new
        {
            Id = t.Column<int>(nullable: false).Annotation("Sqlite:Autoincrement", true),
            OwnerId = t.Column<int>(nullable: false),
            Content = t.Column<string>(nullable: false)
        }, constraints: t =>
        {
            t.PrimaryKey("PK_Notes", x => x.Id);
            t.ForeignKey("FK_Notes_Users_OwnerId", x => x.OwnerId, "Users", "Id", onDelete: ReferentialAction.Cascade);
        });
        b.CreateIndex("IX_Notes_OwnerId", "Notes", "OwnerId");
    }
    protected override void Down(MigrationBuilder b)
    {
        b.DropTable("Notes");
        b.DropTable("Users");
    }
}
