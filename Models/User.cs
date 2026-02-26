using System.ComponentModel.DataAnnotations;
using SafeVault.Validation;

namespace SafeVault.Models
{
    public class User
    {
        [Required(ErrorMessage = "Username is required")]
        [StringLength(50, MinimumLength = 3, ErrorMessage = "Username must be between 3 and 50 characters")]
        [RegularExpression(@"^[a-zA-Z0-9_]+$", ErrorMessage = "Username can only contain letters, numbers, and underscores")]
        [NoMaliciousContent]
        [SqlSafe]
        public string Username { get; set; } = string.Empty;

        [Required(ErrorMessage = "Email is required")]
        [EmailAddress(ErrorMessage = "Please enter a valid email address")]
        [StringLength(100, ErrorMessage = "Email cannot exceed 100 characters")]
        [NoMaliciousContent]
        public string Email { get; set; } = string.Empty;

        [StringLength(500, ErrorMessage = "Comments cannot exceed 500 characters")]
        [SafeHtml]
        [NoMaliciousContent]
        [SqlSafe]
        public string? Comments { get; set; }
    }
}