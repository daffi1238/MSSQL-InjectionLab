namespace VulnShop.Models;

public class LogEntry
{
    public DateTime Timestamp  { get; set; } = DateTime.UtcNow;
    public string   Method     { get; set; } = "";
    public string   Path       { get; set; } = "";
    public string?  QueryString { get; set; }
    public string?  Body        { get; set; }
    public string?  RemoteIp    { get; set; }
    public string?  SqlQuery    { get; set; }   // populated by page models
}
