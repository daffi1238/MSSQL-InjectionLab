namespace VulnShop.Models;

public class Order
{
    public int      Id          { get; set; }
    public int?     UserId      { get; set; }
    public decimal  TotalAmount { get; set; }
    public string   Status      { get; set; } = "pending";
    public DateTime CreatedAt   { get; set; }
    public string?  Username    { get; set; } // populated via JOIN
}
