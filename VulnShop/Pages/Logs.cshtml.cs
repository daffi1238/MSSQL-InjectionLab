using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using VulnShop.Data;
using VulnShop.Models;

namespace VulnShop.Pages;

public class LogsModel : PageModel
{
    private readonly RequestLogStore _store;
    public LogsModel(RequestLogStore store) => _store = store;

    public IReadOnlyList<LogEntry> Logs { get; set; } = Array.Empty<LogEntry>();

    public void OnGet() => Logs = _store.GetAll();

    public IActionResult OnPostClear()
    {
        _store.Clear();
        return RedirectToPage();
    }
}
