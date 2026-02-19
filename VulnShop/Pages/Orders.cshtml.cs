using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;
using VulnShop.Data;
using VulnShop.Models;

namespace VulnShop.Pages;

// <!-- VULNERABILITY: Blind Boolean-based SQL Injection -->
// <!-- SQLi Type: Blind Boolean -->
public class OrdersModel : PageModel
{
    private readonly string _cs;
    private readonly RequestLogStore _logStore;
    private readonly ILogger<OrdersModel> _logger;

    public OrdersModel(IConfiguration config, RequestLogStore logStore, ILogger<OrdersModel> logger)
    {
        _cs       = config.GetConnectionString("DefaultConnection")!;
        _logStore = logStore;
        _logger   = logger;
    }

    [BindProperty(SupportsGet = true, Name = "user")] public string UserParam { get; set; } = "admin";
    [BindProperty(SupportsGet = true)] public string  Mode      { get; set; } = "vuln";

    public List<Order> Orders       { get; set; } = new();
    public string      LastSql      { get; set; } = "";
    public string?     ErrorMessage { get; set; }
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
    //  VULNERABLE — username appended directly into subquery
    //  PAYLOAD EXAMPLES (boolean blind):
    //    user=admin' AND 1=1--          → shows orders (TRUE)
    //    user=admin' AND 1=2--          → shows nothing (FALSE)
    //    user=admin' AND (SELECT COUNT(*) FROM secret_flags)>0--   → TRUE (flags exist)
    //    user=admin' AND (SELECT LEN(FlagValue) FROM secret_flags WHERE Id=1)=30--
    //    user=admin' AND SUBSTRING((SELECT FlagValue FROM secret_flags WHERE Id=1),1,1)='F'--
    // ══════════════════════════════════════════════════════════════════════════
    private async Task LoadVulnerableAsync()
    {
        // VULNERABLE: No sanitisation on `user` parameter
        LastSql = $"SELECT o.Id, o.TotalAmount, o.Status, o.CreatedAt " +
                  $"FROM Orders o " +
                  $"JOIN Users u ON o.UserId = u.Id " +
                  $"WHERE u.Username = '{UserParam}'";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd  = new SqlCommand(LastSql, conn) { CommandTimeout = 15 };
            using var reader = await cmd.ExecuteReaderAsync();
            Orders = SqlHelper.ReadOrders(reader);
        }
        catch (Exception ex)
        {
            ErrorMessage = ex.Message;
            _logger.LogError(ex, "Vulnerable orders error");
        }
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  SECURE — stored procedure with parameter
    // ══════════════════════════════════════════════════════════════════════════
    private async Task LoadSecureAsync()
    {
        LastSql = "EXEC sp_GetOrdersByUsername @Username  -- stored procedure, parameterized";

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd  = new SqlCommand("sp_GetOrdersByUsername", conn)
            {
                CommandType    = System.Data.CommandType.StoredProcedure,
                CommandTimeout = 10
            };
            cmd.Parameters.AddWithValue("@Username", UserParam);
            using var reader = await cmd.ExecuteReaderAsync();
            Orders = SqlHelper.ReadOrders(reader);
        }
        catch (Exception ex)
        {
            ErrorMessage = "Could not retrieve orders.";
            _logger.LogError(ex, "Secure orders error");
        }
    }
}
