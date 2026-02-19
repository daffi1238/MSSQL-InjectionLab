using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;
using VulnShop.Data;
using VulnShop.Models;

namespace VulnShop.Pages;

// <!-- VULNERABILITY: Authentication Bypass via SQL Injection -->
// <!-- SQLi Type: Auth Bypass (comment injection / always-true) -->
public class LoginModel : PageModel
{
    private readonly string _cs;
    private readonly RequestLogStore _logStore;
    private readonly ILogger<LoginModel> _logger;

    public LoginModel(IConfiguration config, RequestLogStore logStore, ILogger<LoginModel> logger)
    {
        _cs       = config.GetConnectionString("DefaultConnection")!;
        _logStore = logStore;
        _logger   = logger;
    }

    [BindProperty] public string  Username     { get; set; } = "";
    [BindProperty] public string  Password     { get; set; } = "";
    [BindProperty] public string  Mode         { get; set; } = "vuln";

    public User?   LoggedInUser  { get; set; }
    public string  LastSql       { get; set; } = "";
    public string? ErrorMessage  { get; set; }
    public string? SuccessMessage{ get; set; }
    public bool    IsVulnMode    => Mode != "secure";

    public void OnGet([FromQuery] string mode = "vuln") { Mode = mode; }

    public async Task OnPostAsync()
    {
        if (IsVulnMode)
            await LoginVulnerableAsync();
        else
            await LoginSecureAsync();

        if (!string.IsNullOrEmpty(LastSql))
        {
            var last = _logStore.GetAll().FirstOrDefault();
            if (last != null) last.SqlQuery = LastSql;
            _logger.LogDebug("[VULN-SQL] {Sql}", LastSql);
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  VULNERABLE — string concatenation in WHERE clause
    //  PAYLOAD EXAMPLES:
    //    Username: admin'--          Password: anything
    //    Username: ' OR '1'='1'--   Password: anything
    //    Username: ' OR 1=1--        Password: anything
    // ══════════════════════════════════════════════════════════════════════════
    private async Task LoginVulnerableAsync()
    {
        // VULNERABLE: Attacker can comment out the password check entirely
        LastSql = $"SELECT Id, Username, Email, Role " +
                  $"FROM Users " +
                  $"WHERE Username='{Username}' AND Password='{Password}'";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd  = new SqlCommand(LastSql, conn);
            cmd.CommandTimeout = 10;
            using var reader = await cmd.ExecuteReaderAsync();
            LoggedInUser = SqlHelper.ReadSingleUser(reader);

            if (LoggedInUser != null)
                SuccessMessage = $"✅ Logged in as <strong>{LoggedInUser.Username}</strong> (Role: {LoggedInUser.Role})";
            else
                ErrorMessage = "Invalid username or password.";
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message; // DB error exposed intentionally
            _logger.LogError(ex, "Vulnerable login error");
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  SECURE — stored procedure with parameters, no string building
    // ══════════════════════════════════════════════════════════════════════════
    private async Task LoginSecureAsync()
    {
        LastSql = "EXEC sp_SecureLogin @Username, @Password  -- parameterized stored procedure";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd  = new SqlCommand("sp_SecureLogin", conn)
            {
                CommandType = System.Data.CommandType.StoredProcedure,
                CommandTimeout = 10
            };
            cmd.Parameters.AddWithValue("@Username", Username);
            cmd.Parameters.AddWithValue("@Password", Password);
            using var reader = await cmd.ExecuteReaderAsync();
            LoggedInUser = SqlHelper.ReadSingleUser(reader);

            if (LoggedInUser != null)
                SuccessMessage = $"✅ Logged in as <strong>{LoggedInUser.Username}</strong> (Role: {LoggedInUser.Role})";
            else
                ErrorMessage = "Invalid username or password.";
        }
        catch (Exception ex)
        {
            ErrorMessage = "Login failed. Please try again.";
            _logger.LogError(ex, "Secure login error");
        }
    }
}
