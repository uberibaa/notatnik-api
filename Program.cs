using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);
var jwtKey = new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(32));
builder.Services.AddDbContext<NotesDb>(o => o.UseSqlite(
    builder.Configuration.GetConnectionString("Notes") ?? "Data Source=notes.db"));
builder.Services.AddScoped<IPasswordHasher<NoteUser>, PasswordHasher<NoteUser>>();
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.WithOrigins(
    builder.Configuration.GetSection("AllowedOrigins").Get<string[]>()
    ?? ["http://localhost:5500", "http://127.0.0.1:5500"]).AllowAnyHeader().AllowAnyMethod()));
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
{
    o.MapInboundClaims = false;
    o.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true, ValidIssuer = "notatnik-api",
        ValidateAudience = true, ValidAudience = "notatnik-client",
        ValidateIssuerSigningKey = true, IssuerSigningKey = jwtKey,
        ValidateLifetime = true, ClockSkew = TimeSpan.Zero
    };
});
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseStaticFiles();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();

using (var scope = app.Services.CreateScope())
    await scope.ServiceProvider.GetRequiredService<NotesDb>().Database.MigrateAsync();

app.MapPost("/register/", async (Credentials input, NotesDb db, IPasswordHasher<NoteUser> hasher) =>
{
    string? email = input.Email?.Trim().ToUpperInvariant();
    if (email is null || email.Length > 254 || !new EmailAddressAttribute().IsValid(email) ||
        string.IsNullOrEmpty(input.Password) || input.Password.Length > 256)
        return Results.BadRequest();
    if (await db.Users.AnyAsync(u => u.Email == email)) return Results.Conflict();
    var user = new NoteUser { Email = email };
    user.PasswordHash = hasher.HashPassword(user, input.Password);
    db.Users.Add(user);
    try { await db.SaveChangesAsync(); }
    catch (DbUpdateException e) when (e.InnerException is Microsoft.Data.Sqlite.SqliteException { SqliteExtendedErrorCode: 2067 })
    { return Results.Conflict(); }
    return Results.Ok();
});

app.MapPost("/login/", async (Credentials input, NotesDb db, IPasswordHasher<NoteUser> hasher) =>
{
    string? email = input.Email?.Trim().ToUpperInvariant();
    if (string.IsNullOrEmpty(email) || string.IsNullOrEmpty(input.Password) || input.Password.Length > 256)
        return Results.Unauthorized();
    var user = await db.Users.SingleOrDefaultAsync(u => u.Email == email);
    if (user is null || hasher.VerifyHashedPassword(user, user.PasswordHash, input.Password) ==
        PasswordVerificationResult.Failed) return Results.Unauthorized();
    var token = new JwtSecurityToken(
        issuer: "notatnik-api", audience: "notatnik-client",
        claims: [new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString(System.Globalization.CultureInfo.InvariantCulture))],
        expires: DateTime.UtcNow.AddHours(1),
        signingCredentials: new SigningCredentials(jwtKey, SecurityAlgorithms.HmacSha256));
    return Results.Json(new JwtSecurityTokenHandler().WriteToken(token));
});

var notes = app.MapGroup("/notes").RequireAuthorization();
notes.MapGet("/", async (ClaimsPrincipal identity, NotesDb db) =>
{
    var userId = Owner(identity);
    return Results.Ok(await db.Notes.Where(n => n.OwnerId == userId).OrderBy(n => n.Id)
        .Select(n => new NoteDto(n.Id, n.Content)).ToListAsync());
});
notes.MapGet("/{id:int}", async (int id, ClaimsPrincipal identity, NotesDb db) =>
{
    var note = await Find(id, Owner(identity), db);
    return note is null ? Results.NotFound() : Results.Ok(new NoteDto(note.Id, note.Content));
});
notes.MapPost("/", async (NoteInput input, ClaimsPrincipal identity, NotesDb db) =>
{
    if (!Valid(input.Content)) return Results.BadRequest();
    var note = new Note { OwnerId = Owner(identity), Content = input.Content! };
    db.Notes.Add(note);
    await db.SaveChangesAsync();
    return Results.Created($"/notes/{note.Id}", new NoteDto(note.Id, note.Content));
});
notes.MapPut("/{id:int}", (int id, NoteInput input, ClaimsPrincipal user, NotesDb db) =>
    Update(id, input, user, db));
notes.MapPut("/", (NoteInput input, ClaimsPrincipal user, NotesDb db) =>
    Update(input.Id, input, user, db));
notes.MapDelete("/{id:int}", (int id, ClaimsPrincipal user, NotesDb db) => Delete(id, user, db));
notes.MapDelete("/", async (int? id, HttpRequest req, ClaimsPrincipal user, NotesDb db) =>
{
    if (id is null && req.HasJsonContentType())
        id = (await req.ReadFromJsonAsync<NoteInput>())?.Id;
    return await Delete(id, user, db);
});
app.Run();

static int Owner(ClaimsPrincipal p) => int.Parse(p.FindFirstValue(JwtRegisteredClaimNames.Sub)!,
    System.Globalization.CultureInfo.InvariantCulture);
static bool Valid(string? content) => !string.IsNullOrWhiteSpace(content) && content.Length <= 10000;
static Task<Note?> Find(int id, int owner, NotesDb db) =>
    db.Notes.SingleOrDefaultAsync(n => n.Id == id && n.OwnerId == owner);
static async Task<IResult> Update(int? id, NoteInput input, ClaimsPrincipal user, NotesDb db)
{
    if (id is null || !Valid(input.Content)) return Results.BadRequest();
    var note = await db.Notes.FindAsync(id.Value);
    if (note is null) return Results.NotFound();
    if (note.OwnerId != Owner(user)) return Results.Forbid();
    note.Content = input.Content!;
    await db.SaveChangesAsync();
    return Results.NoContent();
}
static async Task<IResult> Delete(int? id, ClaimsPrincipal user, NotesDb db)
{
    if (id is null) return Results.BadRequest();
    var note = await db.Notes.FindAsync(id.Value);
    if (note is null) return Results.NotFound();
    if (note.OwnerId != Owner(user)) return Results.Forbid();
    db.Notes.Remove(note);
    await db.SaveChangesAsync();
    return Results.NoContent();
}

record Credentials(string? Email, string? Password);
record NoteInput(int? Id, string? Content);
record NoteDto(int Id, string Content);
public class NoteUser
{
    public int Id { get; set; }
    public string Email { get; set; } = "";
    public string PasswordHash { get; set; } = "";
}
public class Note
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public string Content { get; set; } = "";
}
public class NotesDb(DbContextOptions<NotesDb> options) : DbContext(options)
{
    public DbSet<NoteUser> Users => Set<NoteUser>();
    public DbSet<Note> Notes => Set<Note>();
    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<NoteUser>().HasIndex(u => u.Email).IsUnique();
        b.Entity<Note>().HasOne<NoteUser>().WithMany().HasForeignKey(n => n.OwnerId);
    }
}
