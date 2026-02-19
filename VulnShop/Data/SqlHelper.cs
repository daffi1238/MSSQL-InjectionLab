using Microsoft.Data.SqlClient;
using VulnShop.Models;

namespace VulnShop.Data;

/// <summary>
/// Raw ADO.NET helpers used by both vulnerable and secure page models.
/// </summary>
public static class SqlHelper
{
    // ── Readers ─────────────────────────────────────────────────────────────

    public static List<Product> ReadProducts(SqlDataReader r)
    {
        var list = new List<Product>();
        while (r.Read())
        {
            list.Add(new Product
            {
                Id          = r.IsDBNull(r.GetOrdinal("Id"))          ? 0  : r.GetInt32(r.GetOrdinal("Id")),
                Name        = r.IsDBNull(r.GetOrdinal("Name"))        ? "" : r.GetString(r.GetOrdinal("Name")),
                Description = r.IsDBNull(r.GetOrdinal("Description")) ? null : r.GetString(r.GetOrdinal("Description")),
                Price       = r.IsDBNull(r.GetOrdinal("Price"))       ? 0  : r.GetDecimal(r.GetOrdinal("Price")),
                Stock       = r.IsDBNull(r.GetOrdinal("Stock"))       ? 0  : r.GetInt32(r.GetOrdinal("Stock")),
                CategoryId  = SafeGetNullableInt(r, "CategoryId"),
                ImageUrl    = SafeGetNullableString(r, "ImageUrl"),
            });
        }
        return list;
    }

    public static List<Order> ReadOrders(SqlDataReader r)
    {
        var list = new List<Order>();
        while (r.Read())
        {
            list.Add(new Order
            {
                Id          = r.GetInt32(r.GetOrdinal("Id")),
                TotalAmount = r.GetDecimal(r.GetOrdinal("TotalAmount")),
                Status      = r.GetString(r.GetOrdinal("Status")),
                CreatedAt   = r.GetDateTime(r.GetOrdinal("CreatedAt")),
            });
        }
        return list;
    }

    public static User? ReadSingleUser(SqlDataReader r)
    {
        if (!r.Read()) return null;
        return new User
        {
            Id       = r.GetInt32(r.GetOrdinal("Id")),
            Username = r.GetString(r.GetOrdinal("Username")),
            Email    = SafeGetNullableString(r, "Email"),
            Role     = r.GetString(r.GetOrdinal("Role")),
        };
    }

    public static List<User> ReadUsers(SqlDataReader r)
    {
        var list = new List<User>();
        while (r.Read())
        {
            list.Add(new User
            {
                Id        = r.GetInt32(r.GetOrdinal("Id")),
                Username  = r.GetString(r.GetOrdinal("Username")),
                Email     = SafeGetNullableString(r, "Email"),
                Role      = r.GetString(r.GetOrdinal("Role")),
                Password  = SafeGetNullableString(r, "Password") ?? "",
                CreatedAt = r.IsDBNull(r.GetOrdinal("CreatedAt")) ? default : r.GetDateTime(r.GetOrdinal("CreatedAt")),
            });
        }
        return list;
    }

    public static List<Meter> ReadMeters(SqlDataReader r)
    {
        var list = new List<Meter>();
        while (r.Read())
        {
            list.Add(new Meter
            {
                Id                = SafeGetNullableInt(r, "Id")                ?? 0,
                MeterSerial       = SafeGetNullableString(r, "MeterSerial")       ?? "",
                ModemSerial       = SafeGetNullableString(r, "ModemSerial"),
                UserCode          = SafeGetNullableString(r, "UserCode"),
                Description       = SafeGetNullableString(r, "Description"),
                Manufacturer      = SafeGetNullableString(r, "Manufacturer"),
                Province          = SafeGetNullableString(r, "Province"),
                Municipality      = SafeGetNullableString(r, "Municipality"),
                Zone              = SafeGetNullableString(r, "Zone"),
                CommunicationMode = SafeGetNullableString(r, "CommunicationMode"),
                Roles             = SafeGetNullableString(r, "Roles"),
                MeterTags         = SafeGetNullableString(r, "MeterTags"),
                UserCodeTags      = SafeGetNullableString(r, "UserCodeTags"),
                Service           = SafeGetNullableString(r, "Service"),
                Environment       = SafeGetNullableString(r, "Environment"),
                Address           = SafeGetNullableString(r, "Address"),
                DeviceType        = SafeGetNullableString(r, "DeviceType"),
                Brand             = SafeGetNullableString(r, "Brand"),
                Model             = SafeGetNullableString(r, "Model"),
                SizeClass         = SafeGetNullableString(r, "SizeClass"),
            });
        }
        return list;
    }

    // ── Generic raw query (returns list of string-keyed dicts for UNION dumps) ──
    public static List<Dictionary<string, string>> ReadRaw(SqlDataReader r)
    {
        var list = new List<Dictionary<string, string>>();
        while (r.Read())
        {
            var row = new Dictionary<string, string>();
            for (int i = 0; i < r.FieldCount; i++)
                row[r.GetName(i)] = r.IsDBNull(i) ? "(null)" : r.GetValue(i).ToString() ?? "";
            list.Add(row);
        }
        return list;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────
    private static int? SafeGetNullableInt(SqlDataReader r, string col)
    {
        int ord = r.GetOrdinal(col);
        return r.IsDBNull(ord) ? null : r.GetInt32(ord);
    }

    private static string? SafeGetNullableString(SqlDataReader r, string col)
    {
        try
        {
            int ord = r.GetOrdinal(col);
            return r.IsDBNull(ord) ? null : r.GetString(ord);
        }
        catch { return null; }
    }
}
