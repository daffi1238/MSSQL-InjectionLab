using VulnShop.Models;

namespace VulnShop.Data;

/// <summary>
/// In-memory store for request/SQL logs — visible on /logs.
/// Simulates a poorly-secured audit trail.
/// </summary>
public class RequestLogStore
{
    private readonly List<LogEntry> _logs = new();
    private readonly object _lock = new();
    private const int MaxLogs = 500;

    public void Add(LogEntry entry)
    {
        lock (_lock)
        {
            _logs.Insert(0, entry);
            if (_logs.Count > MaxLogs)
                _logs.RemoveAt(_logs.Count - 1);
        }
    }

    public IReadOnlyList<LogEntry> GetAll()
    {
        lock (_lock) return _logs.AsReadOnly();
    }

    public void Clear()
    {
        lock (_lock) _logs.Clear();
    }
}
