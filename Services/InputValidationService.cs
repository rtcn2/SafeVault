using System.Text.RegularExpressions;
using System.Web;

namespace SafeVault.Services
{
    public interface IInputValidationService
    {
        bool IsValidInput(string input);
        string SanitizeInput(string input);
        bool ContainsMaliciousContent(string input);
        string FilterHtmlTags(string input);
        bool IsValidEmail(string email);
        bool IsValidUsername(string username);
    }

    public class InputValidationService : IInputValidationService
    {
        // Common malicious patterns to detect
        private readonly string[] _maliciousPatterns = {
            @"<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>", // Script tags
            @"javascript:", // JavaScript protocol
            @"vbscript:", // VBScript protocol
            @"on\w+\s*=", // Event handlers (onclick, onload, etc.)
            @"expression\s*\(", // CSS expressions
            @"<\s*iframe", // Iframe tags
            @"<\s*embed", // Embed tags
            @"<\s*object", // Object tags
            @"eval\s*\(", // eval() function
            @"setTimeout\s*\(", // setTimeout function
            @"setInterval\s*\(", // setInterval function
            @"document\.cookie", // Cookie access
            @"document\.write", // Document write
            @"window\.location", // Window location manipulation
            @"\bunion\s+select\b", // SQL Union attacks
            @";\s*drop\s+table\b", // SQL Drop table
            @";\s*delete\s+from\b", // SQL Delete
            @";\s*update\s+\w+\s+set\b", // SQL Update
            @";\s*insert\s+into\b", // SQL Insert
            @"'.*or.*'.*=.*'", // SQL OR injection
            @""".*or.*"".*=.*""", // SQL OR injection with double quotes
            @"\b(exec|execute)\s*\(", // SQL Execute
            @"xp_cmdshell", // SQL Server command execution
            @"sp_executesql" // SQL Server dynamic SQL execution
        };

        private readonly Regex _htmlTagRegex = new Regex(@"<[^>]*>", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private readonly Regex _emailRegex = new Regex(@"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", RegexOptions.Compiled);
        private readonly Regex _usernameRegex = new Regex(@"^[a-zA-Z0-9_]+$", RegexOptions.Compiled);

        public bool IsValidInput(string input)
        {
            if (string.IsNullOrEmpty(input))
                return true;

            // Check for null bytes and control characters
            if (input.Any(c => char.IsControl(c) && c != '\r' && c != '\n' && c != '\t'))
                return false;

            // Check for malicious patterns
            return !ContainsMaliciousContent(input);
        }

        public string SanitizeInput(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Remove null bytes and most control characters (keep \r\n\t)
            input = new string(input.Where(c => !char.IsControl(c) || c == '\r' || c == '\n' || c == '\t').ToArray());

            // HTML encode to prevent XSS
            input = HttpUtility.HtmlEncode(input);

            // Trim whitespace
            input = input.Trim();

            return input;
        }

        public bool ContainsMaliciousContent(string input)
        {
            if (string.IsNullOrEmpty(input))
                return false;

            string lowercaseInput = input.ToLowerInvariant();

            foreach (var pattern in _maliciousPatterns)
            {
                if (Regex.IsMatch(lowercaseInput, pattern, RegexOptions.IgnoreCase))
                    return true;
            }

            return false;
        }

        public string FilterHtmlTags(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Remove all HTML tags
            return _htmlTagRegex.Replace(input, string.Empty);
        }

        public bool IsValidEmail(string email)
        {
            if (string.IsNullOrEmpty(email))
                return false;

            return _emailRegex.IsMatch(email) && !ContainsMaliciousContent(email);
        }

        public bool IsValidUsername(string username)
        {
            if (string.IsNullOrEmpty(username))
                return false;

            return _usernameRegex.IsMatch(username) && 
                   username.Length >= 3 && 
                   username.Length <= 50 && 
                   !ContainsMaliciousContent(username);
        }
    }
}