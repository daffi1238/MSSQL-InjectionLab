using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;
using VulnShop.Data;
using VulnShop.Models;

namespace VulnShop.Pages.Admin;

// <!-- VULNERABILITY: Stacked Queries / Out-of-Band SQL Injection -->
// <!-- SQLi Type: Stacked Queries (multiple statements via semicolon) -->
public class UsersModel : PageModel
{
    private readonly string _cs;
    private readonly RequestLogStore _logStore;
    private readonly ILogger<UsersModel> _logger;

    public UsersModel(IConfiguration config, RequestLogStore logStore, ILogger<UsersModel> logger)
    {
        _cs       = config.GetConnectionString("DefaultConnection")!;
        _logStore = logStore;
        _logger   = logger;
    }

    [BindProperty(SupportsGet = true)] public string  Role { get; set; } = "user";
    [BindProperty(SupportsGet = true)] public string  Mode { get; set; } = "vuln";

    public List<User>  Users        { get; set; } = new();
    public string      LastSql      { get; set; } = "";
    public string?     ErrorMessage { get; set; }
    public string?     SuccessMessage { get; set; }
    public bool        IsVulnMode   => Mode != "secure";

    public async Task OnGetAsync()
    {
        if (IsVulnMode)
            await LoadVulnerableAsync();
        else
            await LoadSecureAsync();

        if (!string.IsNullOrEmpty(LastSql))
        {
            var last = _logStore.GetAll().FirstOrDefault();
            if (last != null) last.SqlQuery = LastSql;
            _logger.LogDebug("[VULN-SQL] {Sql}", LastSql);
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  VULNERABLE — stacked queries allowed via semicolons
    //  PAYLOAD EXAMPLES:
    //    role=user'; INSERT INTO Users(Username,Password,Email,Role) VALUES('pwned','pwned','x@x.com','admin')--
    //    role=user'; UPDATE Users SET Role='admin' WHERE Username='jsmith'--
    //    role=user'; DROP TABLE OrderItems--   (DESTRUCTIVE — careful!)
    //    role=user'; EXEC xp_cmdshell 'whoami'-- (if enabled)
    //    role=user'; EXEC sp_configure 'show advanced options',1; RECONFIGURE--
    // ══════════════════════════════════════════════════════════════════════════
    private async Task LoadVulnerableAsync()
    {
        // VULNERABLE: Role parameter allows stacked queries via semicolon
        LastSql = $"SELECT Id, Username, Email, Role, Password, CreatedAt " +
                  $"FROM Users " +
                  $"WHERE Role = '{Role}'";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            // MultipleActiveResultSets=true allows stacked queries to succeed
            using var cmd  = new SqlCommand(LastSql, conn) { CommandTimeout = 10 };
            using var reader = await cmd.ExecuteReaderAsync();
            Users = SqlHelper.ReadUsers(reader);
            SuccessMessage = $"Found {Users.Count} user(s) with role '{Role}'.";
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
            _logger.LogError(ex, "Vulnerable admin users error");
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  SECURE — whitelist validation + parameterized + least-privilege user
    // ══════════════════════════════════════════════════════════════════════════
    private async Task LoadSecureAsync()
    {
        // SECURE: Strict whitelist — only known role values accepted
        var allowedRoles = new[] { "user", "admin", "moderator" };
        if (!allowedRoles.Contains(Role.ToLower()))
        {
            ErrorMessage = $"Invalid role. Allowed: {string.Join(", ", allowedRoles)}";
            return;
        }

        LastSql = "SELECT Id, Username, Email, Role, CreatedAt FROM Users WHERE Role = @Role";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd  = new SqlCommand(LastSql, conn) { CommandTimeout = 10 };
            cmd.Parameters.AddWithValue("@Role", Role.ToLower());
            using var reader = await cmd.ExecuteReaderAsync();
            Users = SqlHelper.ReadUsers(reader);
            SuccessMessage = $"Found {Users.Count} user(s) with role '{Role}'.";
        }
        catch (Exception ex)
        {
            ErrorMessage = "Could not load users.";
            _logger.LogError(ex, "Secure admin users error");
        }
    }
}
