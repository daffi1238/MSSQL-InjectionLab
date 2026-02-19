using VulnShop.Data;
using VulnShop.Middleware;

var builder = WebApplication.CreateBuilder(args);

// ── Services ────────────────────────────────────────────────────────────────
builder.Services.AddRazorPages();

// Singleton in-memory log store (accessible from all page models)
builder.Services.AddSingleton<RequestLogStore>();

// Make connection string and VULN_MODE available via DI
builder.Services.AddSingleton<IConfiguration>(builder.Configuration);

var app = builder.Build();

// ── Middleware pipeline ──────────────────────────────────────────────────────
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
}

// Request logging FIRST — captures raw input before routing
app.UseMiddleware<RequestLoggingMiddleware>();

app.UseStaticFiles();
app.UseRouting();
app.MapRazorPages();

app.Run();
