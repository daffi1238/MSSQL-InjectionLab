using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;
using VulnShop.Data;
using VulnShop.Models;

namespace VulnShop.Pages;

// <!-- VULNERABILITY: UNION-based SQL Injection via unvalidated integer parameter -->
// <!-- SQLi Type: UNION-based in-band -->
public class ProductModel : PageModel
{
    private readonly string _cs;
    private readonly RequestLogStore _logStore;
    private readonly ILogger<ProductModel> _logger;

    public ProductModel(IConfiguration config, RequestLogStore logStore, ILogger<ProductModel> logger)
    {
        _cs       = config.GetConnectionString("DefaultConnection")!;
        _logStore = logStore;
        _logger   = logger;
    }

    [BindProperty(SupportsGet = true)] public string  Id   { get; set; } = "1"; // string to allow SQLi
    [BindProperty(SupportsGet = true)] public string  Mode { get; set; } = "vuln";

    public Product?  Product      { get; set; }
    public List<Dictionary<string, string>> RawRows { get; set; } = new();
    public string    LastSql      { get; set; } = "";
    public string?   ErrorMessage { get; set; }
    public bool      IsVulnMode   => Mode != "secure";
    public int       ColumnCount  { get; set; } = 7;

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
    //  VULNERABLE — integer parameter treated as string, UNION possible
    //  PAYLOAD EXAMPLES:
    //    id=0 UNION SELECT 1,2,3,4,5,6,7--
    //    id=0 UNION SELECT 1,Username,Password,Role,5,6,7 FROM Users--
    //    id=0 UNION SELECT 1,FlagName,FlagValue,4,5,6,7 FROM secret_flags--
    //    id=1; SELECT @@version,2,3,4,5,6,7-- (column count discovery)
    // ══════════════════════════════════════════════════════════════════════════
    private async Task LoadVulnerableAsync()
    {
        // VULNERABLE: Id is not cast to int — treats it as raw SQL fragment
        LastSql = $"SELECT p.Id, p.Name, p.Description, p.Price, p.Stock, p.CategoryId, p.ImageUrl " +
                  $"FROM Products p " +
                  $"WHERE p.Id = {Id}";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd = new SqlCommand(LastSql, conn) { CommandTimeout = 10 };
            using var reader = await cmd.ExecuteReaderAsync();

            RawRows = SqlHelper.ReadRaw(reader);
            if (RawRows.Count > 0 && RawRows[0].ContainsKey("Name"))
            {
                Product = new Product
                {
                    Id          = int.TryParse(RawRows[0].GetValueOrDefault("Id"), out var pid) ? pid : 0,
                    Name        = RawRows[0].GetValueOrDefault("Name") ?? "",
                    Description = RawRows[0].GetValueOrDefault("Description"),
                    Price       = decimal.TryParse(RawRows[0].GetValueOrDefault("Price"), out var pr) ? pr : 0,
                    Stock       = int.TryParse(RawRows[0].GetValueOrDefault("Stock"), out var st) ? st : 0,
                };
            }
            ColumnCount = RawRows.FirstOrDefault()?.Count ?? 7;
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
            _logger.LogError(ex, "Vulnerable product error");
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  SECURE — strongly typed int, parameterized query
    // ══════════════════════════════════════════════════════════════════════════
    private async Task LoadSecureAsync()
    {
        // SECURE: Parse to int first — any non-integer input is rejected
        if (!int.TryParse(Id, out int safeId))
        {
            ErrorMessage = "Invalid product ID.";
            return;
        }

        LastSql = "SELECT p.Id, p.Name, p.Description, p.Price, p.Stock, p.CategoryId, p.ImageUrl " +
                  "FROM Products p WHERE p.Id = @Id";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd = new SqlCommand(LastSql, conn) { CommandTimeout = 10 };
            cmd.Parameters.AddWithValue("@Id", safeId);
            using var reader = await cmd.ExecuteReaderAsync();
            var products = SqlHelper.ReadProducts(reader);
            Product = products.FirstOrDefault();
            if (Product == null) ErrorMessage = "Product not found.";
        }
        catch (Exception ex)
        {
            ErrorMessage = "Could not load product.";
            _logger.LogError(ex, "Secure product error");
        }
    }
}
