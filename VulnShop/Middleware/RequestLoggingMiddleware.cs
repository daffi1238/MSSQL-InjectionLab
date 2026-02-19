using VulnShop.Data;
using VulnShop.Models;

namespace VulnShop.Middleware;

/// <summary>
/// Logs every request (path, query string, POST body) to the in-memory store.
/// Visible at /logs — intentionally insecure monitoring demo.
/// </summary>
public class RequestLoggingMiddleware
{
    private readonly RequestDelegate _next;
    private readonly RequestLogStore _store;
    private readonly ILogger<RequestLoggingMiddleware> _logger;

    public RequestLoggingMiddleware(
        RequestDelegate next,
        RequestLogStore store,
        ILogger<RequestLoggingMiddleware> logger)
    {
        _next   = next;
        _store  = store;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext ctx)
    {
        // Enable buffering so we can read the body
        ctx.Request.EnableBuffering();

        string? body = null;
        if (ctx.Request.ContentLength > 0 &&
            ctx.Request.ContentType?.Contains("application/x-www-form-urlencoded") == true)
        {
            using var reader = new StreamReader(ctx.Request.Body, leaveOpen: true);
            body = await reader.ReadToEndAsync();
            ctx.Request.Body.Position = 0;
        }

        var entry = new LogEntry
        {
            Timestamp   = DateTime.UtcNow,
            Method      = ctx.Request.Method,
            Path        = ctx.Request.Path,
            QueryString = ctx.Request.QueryString.HasValue ? ctx.Request.QueryString.Value : null,
            Body        = body,
            RemoteIp    = ctx.Connection.RemoteIpAddress?.ToString(),
        };

        // Only log interesting paths (skip static files)
        if (!ctx.Request.Path.StartsWithSegments("/lib") &&
            !ctx.Request.Path.StartsWithSegments("/css") &&
            !ctx.Request.Path.StartsWithSegments("/js")  &&
            !ctx.Request.Path.StartsWithSegments("/images"))
        {
            _store.Add(entry);
            _logger.LogInformation("[REQUEST] {Method} {Path}{QS} Body={Body}",
                entry.Method, entry.Path, entry.QueryString, entry.Body);
        }

        await _next(ctx);
    }
}
