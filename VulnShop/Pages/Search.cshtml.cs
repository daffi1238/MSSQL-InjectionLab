using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;
using VulnShop.Data;
using VulnShop.Models;

namespace VulnShop.Pages;

// <!-- VULNERABILITY: Classic in-band SQL Injection via string concatenation -->
// <!-- SQLi Type: Classic / In-Band -->
public class SearchModel : PageModel
{
    private readonly string _cs;
    private readonly RequestLogStore _logStore;
    private readonly ILogger<SearchModel> _logger;

    public SearchModel(IConfiguration config, RequestLogStore logStore, ILogger<SearchModel> logger)
    {
        _cs       = config.GetConnectionString("DefaultConnection")!;
        _logStore = logStore;
        _logger   = logger;
    }

    [BindProperty(SupportsGet = true)] public string? Q    { get; set; }
    [BindProperty(SupportsGet = true)] public string  Mode { get; set; } = "vuln";

    public List<Product>  Products     { get; set; } = new();
    public string         LastSql      { get; set; } = "";
    public string?        ErrorMessage { get; set; }
    public bool           IsVulnMode   => Mode != "secure";

    public async Task OnGetAsync()
    {
        if (string.IsNullOrEmpty(Q)) return;

        if (IsVulnMode)
            await RunVulnerableAsync();
        else
            await RunSecureAsync();

        // Log the SQL query to the in-memory store
        if (!string.IsNullOrEmpty(LastSql))
        {
            var last = _logStore.GetAll().FirstOrDefault();
            if (last != null) last.SqlQuery = LastSql;
            _logger.LogDebug("[VULN-SQL] {Sql}", LastSql);
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  VULNERABLE — string concatenation, no sanitisation
    //  PAYLOAD EXAMPLES:
    //    ' OR '1'='1
    //    ' UNION SELECT 1,table_name,3,4,5,6,7 FROM information_schema.tables--
    //    ' UNION SELECT 1,FlagValue,3,4,5,6,7 FROM secret_flags--
    // ══════════════════════════════════════════════════════════════════════════
    private async Task RunVulnerableAsync()
    {
        // VULNERABLE: Direct string concatenation — never do this in production!
        LastSql = $"SELECT p.Id, p.Name, p.Description, p.Price, p.Stock, p.CategoryId, p.ImageUrl " +
                  $"FROM Products p " +
                  $"WHERE p.Name LIKE '%{Q}%' OR p.Description LIKE '%{Q}%'";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd  = new SqlCommand(LastSql, conn);
            cmd.CommandTimeout = 10;
            using var reader = await cmd.ExecuteReaderAsync();
            Products = SqlHelper.ReadProducts(reader);
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message; // Intentionally leaking DB errors
            _logger.LogError(ex, "Search error");
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  SECURE — parameterized query
    // ══════════════════════════════════════════════════════════════════════════
    private async Task RunSecureAsync()
    {
        LastSql = "SELECT p.Id, p.Name, p.Description, p.Price, p.Stock, p.CategoryId, p.ImageUrl " +
                  "FROM Products p " +
                  "WHERE p.Name LIKE @Term OR p.Description LIKE @Term";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd  = new SqlCommand(LastSql, conn);
            cmd.Parameters.AddWithValue("@Term", $"%{Q}%");
            cmd.CommandTimeout = 10;
            using var reader = await cmd.ExecuteReaderAsync();
            Products = SqlHelper.ReadProducts(reader);
        }
        catch (Exception ex)
        {
            ErrorMessage = "An error occurred while searching. Please try again.";
            _logger.LogError(ex, "Secure search error");
        }
    }
}
