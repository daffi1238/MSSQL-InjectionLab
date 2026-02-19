using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using VulnShop.Data;
using VulnShop.Models;

namespace VulnShop.Pages;

// <!-- VULNERABILITY: Multi-parameter SQL Injection via JSON POST body -->
// <!-- SQLi Type: Classic in-band via 5 injectable parameters deserialized from nested JSON -->
// <!-- Vulnerable params: ruoli, meterTags, userCodeTags, communicationMode, genericZone -->
[IgnoreAntiforgeryToken]
public class MetersModel : PageModel
{
    private readonly string _cs;
    private readonly RequestLogStore _logStore;
    private readonly ILogger<MetersModel> _logger;

    public MetersModel(IConfiguration config, RequestLogStore logStore, ILogger<MetersModel> logger)
    {
        _cs       = config.GetConnectionString("DefaultConnection")!;
        _logStore = logStore;
        _logger   = logger;
    }

    [BindProperty(SupportsGet = true)] public string Mode { get; set; } = "vuln";
    public bool IsVulnMode => Mode != "secure";

    // GET: render the interactive UI
    public void OnGet() { }

    // ══════════════════════════════════════════════════════════════════════════
    //  POST (application/json)
    //  Body: { "genericValues": "{...escaped inner JSON...}" }
    //  Inner JSON fields: codute, meterSerial, modemSerial, idtlt, descrizione,
    //    costruttore, provincia, comune, impianto, brand, model, contatoreIntegrato,
    //    ruoli ← INJECTABLE, sizeClass, soloInstallati, annualConsumptionRange,
    //    devicetype, meterTags ← INJECTABLE, userCodeTags ← INJECTABLE,
    //    communicationMode ← INJECTABLE, address,
    //    genericService, genericEnvironment, genericZone ← INJECTABLE, topcount
    //
    //  PAYLOAD EXAMPLES:
    //    ruoli:           M','G') UNION SELECT 1,FlagValue,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM secret_flags--
    //    communicationMode: ');ORDER BY 20--                    ← column count probe
    //    communicationMode: ') UNION SELECT NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM secret_flags--
    //    genericZone:     %' OR '1'='1                          ← dump all zones
    //    meterTags:       %' AND 1=2 UNION SELECT 1,table_name,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20 FROM information_schema.tables--
    //    userCodeTags:    %'; INSERT INTO Users(Username,Password,Email,Role) VALUES('hax','hax','h@h.com','admin')--
    // ══════════════════════════════════════════════════════════════════════════
    public async Task<IActionResult> OnPostAsync([FromBody] MeterSearchRequest? request)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.GenericValues))
            return new JsonResult(new { error = "Missing or empty genericValues in request body" }) { StatusCode = 400 };

        GenericValues? gv;
        try
        {
            gv = JsonSerializer.Deserialize<GenericValues>(
                request.GenericValues,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (JsonException ex)
        {
            return new JsonResult(new { error = $"Invalid genericValues JSON: {ex.Message}" }) { StatusCode = 400 };
        }

        if (gv == null)
            return new JsonResult(new { error = "Could not parse genericValues" }) { StatusCode = 400 };

        return IsVulnMode
            ? await RunVulnerableAsync(gv)
            : await RunSecureAsync(gv);
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  VULNERABLE — 5 parameters injected directly via string concatenation
    // ══════════════════════════════════════════════════════════════════════════
    private async Task<IActionResult> RunVulnerableAsync(GenericValues gv)
    {
        var topCount = int.TryParse(gv.Topcount, out var tc) ? Math.Min(Math.Abs(tc), 500) : 100;

        var sb = new StringBuilder();
        sb.AppendLine($"SELECT TOP {topCount}");
        sb.AppendLine("    m.Id, m.MeterSerial, m.ModemSerial, m.UserCode,");
        sb.AppendLine("    m.Description, m.Manufacturer, m.Province, m.Municipality,");
        sb.AppendLine("    m.Zone, m.CommunicationMode, m.Roles, m.MeterTags,");
        sb.AppendLine("    m.UserCodeTags, m.Service, m.Environment, m.Address,");
        sb.AppendLine("    m.DeviceType, m.Brand, m.Model, m.SizeClass");
        sb.AppendLine("FROM Meters m");
        sb.AppendLine("WHERE (1=1)");

        // ── INJECTABLE PARAMETERS ──────────────────────────────────────────
        if (!string.IsNullOrEmpty(gv.Ruoli))
            // VULNERABLE: ruoli directly concatenated into IN clause
            sb.AppendLine($"  AND (m.Roles IN ('{gv.Ruoli}'))");                  // ← INJECT HERE

        if (!string.IsNullOrEmpty(gv.GenericZone))
            // VULNERABLE: genericZone directly concatenated into LIKE
            sb.AppendLine($"  AND (m.Zone LIKE '%{gv.GenericZone}%')");           // ← INJECT HERE

        if (!string.IsNullOrEmpty(gv.CommunicationMode))
            // VULNERABLE: communicationMode directly concatenated into equality check
            sb.AppendLine($"  AND (m.CommunicationMode = '{gv.CommunicationMode}')"); // ← INJECT HERE

        if (!string.IsNullOrEmpty(gv.MeterTags))
            // VULNERABLE: meterTags directly concatenated into LIKE
            sb.AppendLine($"  AND (m.MeterTags LIKE '%{gv.MeterTags}%')");        // ← INJECT HERE

        if (!string.IsNullOrEmpty(gv.UserCodeTags))
            // VULNERABLE: userCodeTags directly concatenated into LIKE
            sb.AppendLine($"  AND (m.UserCode LIKE '%{gv.UserCodeTags}%')");      // ← INJECT HERE
        // ── END INJECTABLE ─────────────────────────────────────────────────

        // Non-injectable filters (truncated, not in vuln set)
        if (!string.IsNullOrEmpty(gv.GenericService))
            sb.AppendLine($"  AND m.Service = '{Trunc(gv.GenericService, 5)}'");
        if (!string.IsNullOrEmpty(gv.GenericEnvironment))
            sb.AppendLine($"  AND m.Environment = '{Trunc(gv.GenericEnvironment, 5)}'");

        var sql = sb.ToString();
        var meters = new List<Meter>();
        string? errorMsg = null;

        try
        {
            using var conn   = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd    = new SqlCommand(sql, conn) { CommandTimeout = 15 };
            using var reader = await cmd.ExecuteReaderAsync();
            meters = SqlHelper.ReadMeters(reader);
        }
        catch (Exception ex)
        {
            errorMsg = ex.Message; // Intentionally leak DB error in vuln mode
            _logger.LogError(ex, "Meters vulnerable query error");
        }

        LogSql(sql);

        return new JsonResult(new
        {
            mode    = "vuln",
            sql,
            count   = meters.Count,
            results = meters,
            error   = errorMsg,
        });
    }

    // ══════════════════════════════════════════════════════════════════════════
    //  SECURE — parameterized + input validation + whitelist where applicable
    // ══════════════════════════════════════════════════════════════════════════
    private async Task<IActionResult> RunSecureAsync(GenericValues gv)
    {
        var topCount = int.TryParse(gv.Topcount, out var tc) ? Math.Clamp(tc, 1, 500) : 100;

        // Whitelist: ruoli — only letters and commas
        var ruoliClean = string.IsNullOrEmpty(gv.Ruoli)
            ? null
            : new string(gv.Ruoli.Where(c => char.IsLetter(c) || c == ',').ToArray());

        // Whitelist: service/environment — only single uppercase letter
        var svcClean = ValidateSingleLetter(gv.GenericService);
        var envClean = ValidateSingleLetter(gv.GenericEnvironment);

        const string sql =
            "SELECT TOP (@TopCount) " +
            "  m.Id, m.MeterSerial, m.ModemSerial, m.UserCode, " +
            "  m.Description, m.Manufacturer, m.Province, m.Municipality, " +
            "  m.Zone, m.CommunicationMode, m.Roles, m.MeterTags, " +
            "  m.UserCodeTags, m.Service, m.Environment, m.Address, " +
            "  m.DeviceType, m.Brand, m.Model, m.SizeClass " +
            "FROM Meters m " +
            "WHERE (1=1) " +
            "  AND (@Ruoli       IS NULL OR m.Roles             LIKE '%' + @Ruoli + '%') " +
            "  AND (@Zone        IS NULL OR m.Zone              LIKE '%' + @Zone  + '%') " +
            "  AND (@CommMode    IS NULL OR m.CommunicationMode = @CommMode) " +
            "  AND (@MeterTags   IS NULL OR m.MeterTags         LIKE '%' + @MeterTags + '%') " +
            "  AND (@UserCode    IS NULL OR m.UserCode          LIKE '%' + @UserCode + '%') " +
            "  AND (@Service     IS NULL OR m.Service           = @Service) " +
            "  AND (@Environment IS NULL OR m.Environment       = @Environment)";

        var meters  = new List<Meter>();
        string? errorMsg = null;

        try
        {
            using var conn = new SqlConnection(_cs);
            await conn.OpenAsync();
            using var cmd  = new SqlCommand(sql, conn) { CommandTimeout = 10 };
            cmd.Parameters.AddWithValue("@TopCount",   topCount);
            AddNullable(cmd, "@Ruoli",       ruoliClean);
            AddNullable(cmd, "@Zone",        gv.GenericZone);
            AddNullable(cmd, "@CommMode",    gv.CommunicationMode);
            AddNullable(cmd, "@MeterTags",   gv.MeterTags);
            AddNullable(cmd, "@UserCode",    gv.UserCodeTags);
            AddNullable(cmd, "@Service",     svcClean);
            AddNullable(cmd, "@Environment", envClean);
            using var reader = await cmd.ExecuteReaderAsync();
            meters = SqlHelper.ReadMeters(reader);
        }
        catch (Exception ex)
        {
            errorMsg = "Query error.";
            _logger.LogError(ex, "Meters secure query error");
        }

        LogSql(sql);

        return new JsonResult(new
        {
            mode    = "secure",
            sql,
            count   = meters.Count,
            results = meters,
            error   = errorMsg,
        });
    }

    // ── Helpers ──────────────────────────────────────────────────────────────
    private void LogSql(string sql)
    {
        var last = _logStore.GetAll().FirstOrDefault();
        if (last != null) last.SqlQuery = sql;
        _logger.LogDebug("[VULN-SQL] {Sql}", sql);
    }

    private static string? Trunc(string? s, int max) =>
        string.IsNullOrEmpty(s) ? null : (s.Length > max ? s[..max] : s);

    private static string? ValidateSingleLetter(string? s) =>
        !string.IsNullOrEmpty(s) && s.Length == 1 && char.IsLetter(s[0]) ? s.ToUpper() : null;

    private static void AddNullable(SqlCommand cmd, string name, string? val) =>
        cmd.Parameters.AddWithValue(name, string.IsNullOrEmpty(val) ? DBNull.Value : val);
}

// ── DTO types ────────────────────────────────────────────────────────────────
public class MeterSearchRequest
{
    [JsonPropertyName("genericValues")]
    public string GenericValues { get; set; } = "";
}

public class GenericValues
{
    [JsonPropertyName("codute")]                  public string? Codute                 { get; set; }
    [JsonPropertyName("coduteOption")]            public string? CoduteOption           { get; set; }
    [JsonPropertyName("meterSerial")]             public string? MeterSerial            { get; set; }
    [JsonPropertyName("meterSerialOption")]       public string? MeterSerialOption      { get; set; }
    [JsonPropertyName("modemSerial")]             public string? ModemSerial            { get; set; }
    [JsonPropertyName("modemSerialOption")]       public string? ModemSerialOption      { get; set; }
    [JsonPropertyName("idtlt")]                   public string? Idtlt                  { get; set; }
    [JsonPropertyName("idtltOption")]             public string? IdtltOption            { get; set; }
    [JsonPropertyName("descrizione")]             public string? Descrizione            { get; set; }
    [JsonPropertyName("costruttore")]             public string? Costruttore            { get; set; }
    [JsonPropertyName("provincia")]               public string? Provincia              { get; set; }
    [JsonPropertyName("comune")]                  public string? Comune                 { get; set; }
    [JsonPropertyName("impianto")]                public string? Impianto               { get; set; }
    [JsonPropertyName("brand")]                   public string? Brand                  { get; set; }
    [JsonPropertyName("model")]                   public string? Model                  { get; set; }
    [JsonPropertyName("contatoreIntegrato")]      public string? ContatoreIntegrato     { get; set; }
    [JsonPropertyName("ruoli")]                   public string? Ruoli                  { get; set; }
    [JsonPropertyName("sizeClass")]               public string? SizeClass              { get; set; }
    [JsonPropertyName("soloInstallati")]          public string? SoloInstallati         { get; set; }
    [JsonPropertyName("annualConsumptionRange")]  public string? AnnualConsumptionRange { get; set; }
    [JsonPropertyName("devicetype")]              public string? Devicetype             { get; set; }
    [JsonPropertyName("meterTags")]               public string? MeterTags              { get; set; }
    [JsonPropertyName("userCodeTags")]            public string? UserCodeTags           { get; set; }
    [JsonPropertyName("communicationMode")]       public string? CommunicationMode      { get; set; }
    [JsonPropertyName("address")]                 public string? Address                { get; set; }
    [JsonPropertyName("genericService")]          public string? GenericService         { get; set; }
    [JsonPropertyName("genericEnvironment")]      public string? GenericEnvironment     { get; set; }
    [JsonPropertyName("genericZone")]             public string? GenericZone            { get; set; }
    [JsonPropertyName("topcount")]                public string? Topcount               { get; set; }
}
