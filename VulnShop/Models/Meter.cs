namespace VulnShop.Models;

public class Meter
{
    public int      Id                { get; set; }
    public string   MeterSerial       { get; set; } = "";
    public string?  ModemSerial       { get; set; }
    public string?  UserCode          { get; set; }
    public string?  Description       { get; set; }
    public string?  Manufacturer      { get; set; }
    public string?  Province          { get; set; }
    public string?  Municipality      { get; set; }
    public string?  Plant             { get; set; }
    public string?  Brand             { get; set; }
    public string?  Model             { get; set; }
    public string?  Roles             { get; set; }
    public string?  SizeClass         { get; set; }
    public string?  MeterTags         { get; set; }
    public string?  UserCodeTags      { get; set; }
    public string?  CommunicationMode { get; set; }
    public string?  Address           { get; set; }
    public string?  Service           { get; set; }
    public string?  Environment       { get; set; }
    public string?  Zone              { get; set; }
    public string?  DeviceType        { get; set; }
    public decimal? AnnualConsumption { get; set; }
}
