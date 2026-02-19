using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;
using VulnShop.Data;
using VulnShop.Models;

namespace VulnShop.Pages;

// <!-- VULNERABILITY: Blind Time-based SQL Injection (WAITFOR DELAY) -->
// <!-- SQLi Type: Time-based Blind -->
public class ProfileModel : PageModel
{
    private readonly string _cs;
    private readonly RequestLogStore _logStore;
    private readonly ILogger<ProfileModel> _logger;

    public ProfileModel(IConfiguration config, RequestLogStore logStore, ILogger<ProfileModel> logger)
    {
        _cs       = config.GetConnectionString("DefaultConnection")!;
        _logStore = logStore;
        _logger   = logger;
    }

    [BindProperty(SupportsGet = true)] public string  Username     { get; set; } = "admin";
    [BindProperty(SupportsGet = true)] public string  Mode         { get; set; } = "vuln";

    public User?   Profile       { get; set; }
    public string  LastSql       { get; set; } = "";
    public string? ErrorMessage  { get; set; }
    public long    ElapsedMs     { get; set; }
    public bool    IsVulnMode    => Mode != "secure";

    public async Task OnGetAsync()
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();

        if (IsVulnMode)
            await LoadVulnerableAsync();
        else
            await LoadSecureAsync();

        sw.Stop();
        ElapsedMs = sw.ElapsedMilliseconds;

        if (!string.IsNullOrEmpty(LastSql))
        {
            var last = _logStore.GetAll().FirstOrDefault();
            if (last != null) last.SqlQuery = LastSql;
            _logger.LogDebug("[VULN-SQL] {Sql} ({Ms}ms)", LastSql, ElapsedMs);
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  VULNERABLE — allows WAITFOR DELAY injection for time-based blind exfil
    //  PAYLOAD EXAMPLES:
    //    username=admin'; WAITFOR DELAY '0:0:5'--          → 5-second delay
    //    username=admin' AND 1=(SELECT 1 WHERE (SELECT password FROM Users
    //      WHERE username='admin') LIKE 'admin%') WAITFOR DELAY '0:0:3'--
    //    username='; IF (SELECT COUNT(*) FROM secret_flags)>0 WAITFOR DELAY '0:0:5'--
    //    username=admin' AND IF(1=1, WAITFOR DELAY '0:0:3', 0)--  (MySQL-style, won't work)
    //  MSSQL correct time-based:
    //    username=admin'; IF (1=1) WAITFOR DELAY '0:0:5'--
    //    username=admin'; IF (SELECT SUBSTRING(password,1,1) FROM Users WHERE username='admin')='a' WAITFOR DELAY '0:0:5'--
    // ══════════════════════════════════════════════════════════════════════════
    private async Task LoadVulnerableAsync()
    {
        // VULNERABLE: Username directly concatenated — WAITFOR DELAY injection works
        LastSql = $"SELECT Id, Username, Email, Role, CreatedAt " +
                  $"FROM Users " +
                  $"WHERE Username = '{Username}'";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd  = new SqlCommand(LastSql, conn) { CommandTimeout = 30 };
            using var reader = await cmd.ExecuteReaderAsync();
            if (reader.Read())
            {
                Profile = new User
                {
                    Id        = reader.GetInt32(0),
                    Username  = reader.GetString(1),
                    Email     = reader.IsDBNull(2) ? null : reader.GetString(2),
                    Role      = reader.GetString(3),
                    CreatedAt = reader.GetDateTime(4),
                };
            }
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
            _logger.LogError(ex, "Vulnerable profile error");
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  SECURE — whitelist validation + parameterized query
    // ══════════════════════════════════════════════════════════════════════════
    private async Task LoadSecureAsync()
    {
        // SECURE: Whitelist — only alphanumeric + underscore usernames accepted
        if (!System.Text.RegularExpressions.Regex.IsMatch(Username, @"^[a-zA-Z0-9_]{1,50}$"))
        {
            ErrorMessage = "Invalid username format.";
            return;
        }

        LastSql = "SELECT Id, Username, Email, Role, CreatedAt FROM Users WHERE Username = @Username";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd  = new SqlCommand(LastSql, conn) { CommandTimeout = 10 };
            cmd.Parameters.AddWithValue("@Username", Username);
            using var reader = await cmd.ExecuteReaderAsync();
            if (reader.Read())
            {
                Profile = new User
                {
                    Id        = reader.GetInt32(0),
                    Username  = reader.GetString(1),
                    Email     = reader.IsDBNull(2) ? null : reader.GetString(2),
                    Role      = reader.GetString(3),
                    CreatedAt = reader.GetDateTime(4),
                };
            }
            else
            {
                ErrorMessage = "User not found.";
            }
        }
        catch (Exception ex)
        {
            ErrorMessage = "Could not load profile.";
            _logger.LogError(ex, "Secure profile error");
        }
    }
}
