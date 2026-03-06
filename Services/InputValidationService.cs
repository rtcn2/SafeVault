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
        string SanitizeForDatabase(string input);
        string SanitizeForOutput(string input);
    }

    public class InputValidationService : IInputValidationService
    {
        // Common malicious patterns to detect
        private readonly string[] _maliciousPatterns = {
            // XSS Detection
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
            
            // SQL Injection Detection 
            @"'\s*union\s+", // Union-based SQL injection (flexible)
            @"union\s+select", // Union select patterns
            @"union\s+all\s+select", // Union all select patterns
            @"'\s*or\s+'", // Basic OR injection
            @""".*or.*""", // OR injection with double quotes
            @"'\s*and\s+\d+=\d+", // AND 1=1 type injections
            @"'\s*or\s+\d+=\d+", // OR 1=1 type injections
            @"'\s*and\s+'[^']*'='[^']*'", // AND 'a'='a' type injections
            @";\s*drop\s+table", // SQL Drop table
            @";\s*delete\s+from", // SQL Delete
            @";\s*update\s+\w+\s+set", // SQL Update  
            @";\s*insert\s+into", // SQL Insert
            @";\s*create\s+table", // SQL Create table
            @"\b(exec|execute)\s*\(", // SQL Execute
            @"xp_cmdshell", // SQL Server command execution
            @"sp_executesql", // SQL Server dynamic SQL execution
            @"waitfor\s+delay", // Time-based SQL injection
            @"benchmark\s*\(", // MySQL benchmark function
            @"pg_sleep\s*\(", // PostgreSQL sleep function
            @"--\s*$", // SQL comments at end
            @"/\*.*\*/", // SQL block comments
            @"1'='1", // Common bypass attempt
            @"1""=""1", // Common bypass with double quotes
            
            // Command Injection Detection
            @";\s*cat\s+", // Unix cat command
            @";\s*ls\s+", // Unix ls command
            @";\s*pwd\s*", // Unix pwd command
            @";\s*whoami\s*", // whoami command
            @";\s*id\s*", // Unix id command
            @";\s*ps\s+", // Process listing
            @";\s*netstat\s+", // Network status
            @";\s*rm\s+", // Remove command
            @";\s*mv\s+", // Move command
            @";\s*cp\s+", // Copy command
            @";\s*chmod\s+", // Change permissions
            @"&&\s*", // Command chaining
            @"&\s+", // Single ampersand command chaining
            @"\|\s*", // Pipe operator
            @"`[^`]*`", // Command substitution
            @"\$\([^)]*\)", // Command substitution
            @">\s*/", // Output redirection to system paths
            @"<\s*/", // Input redirection from system paths
            
            // Path Traversal Detection
            @"\.\./", // Unix path traversal
            @"\.\.\\", // Windows path traversal  
            @"\.\.%2f", // URL encoded path traversal
            @"\.\.%5c", // URL encoded Windows path traversal            @"%2e%2e%2f", // Double URL encoded path traversal
            @"%2e%2e%5c", // Double URL encoded Windows path traversal  
            @"%2e%2e/", // Mixed encoding path traversal
            @"%2e%2e%2f%2e%2e%2f", // Multiple directory traversal
            @"%2e%2e%2f.*%2fetc%2f", // Targeting system files
            @"%252f", // Double URL encoded forward slash
            @"%252e", // Double URL encoded dot
            @"\.\.%252f", // Mixed single and double encoding
            @"%c0%af", // UTF-8 encoded forward slash bypass
            @"%c1%1c", // UTF-8 encoded backslash bypass
            @"..%c0%af", // UTF-8 path traversal            @"/etc/passwd", // Common target file
            @"/etc/shadow", // Common target file
            @"\\windows\\system32", // Windows system directory
            @"\.\.(.){0,20}/", // Advanced path traversal with wildcards
            
            // LDAP Injection Detection
            @"\)\s*\(\s*\|", // LDAP OR injection
            @"\)\s*\(\s*&", // LDAP AND injection  
            @"\*\)\s*\(", // LDAP wildcard injection
            @"\(\s*\|\s*\(", // LDAP complex OR
            @"password\s*=\s*\*", // LDAP password wildcard
            
            // URL Encoding Bypass Detection
            @"%3c.*%3e", // Encoded angle brackets
            @"%22.*%22", // Encoded quotes
            @"%27.*%27", // Encoded single quotes
            @"%3b", // Encoded semicolon
            @"%7c", // Encoded pipe
            @"%26", // Encoded ampersand
            @"%60", // Encoded backtick
            
            // Other Injection Detection
            @"alert\s*\(", // JavaScript alert
            @"prompt\s*\(", // JavaScript prompt
            @"confirm\s*\(", // JavaScript confirm
            @"fromcharcode\s*\(", // Character encoding bypass
            @"char\s*\(", // SQL char function for bypass
            @"concat\s*\(", // String concatenation for bypass
            @"load_file\s*\(", // MySQL file reading
            @"into\s+outfile", // MySQL file writing
            
            // Polyglot XSS Detection
            @"['""`;!--].*<[^>]*>=?.*[&\{\(\)]", // Polyglot XSS patterns
            @"'';.*--.*[<>].*=.*&.*[\{\(\)]", // Specific polyglot format
            
            // Data URI Detection  
            @"data\s*:\s*.*base64", // Data URI with base64
            @"data\s*:\s*text/html", // Data URI HTML content
            @"data\s*:\s*application/.*script", // Data URI script content
            
            // JSON Injection Detection
            @""",\s*""[^""]+"":\s*(true|false|null|\d+)", // JSON property injection
            @"\}.*,.*\{", // JSON object breaking
            @"\\"".*"".*:", // JSON escape injection
            @"""__proto__""", // Prototype pollution attempt
            @"constructor\.prototype", // Constructor prototype pollution
            
            // JSONP/Callback Manipulation
            @"callback\s*=\s*[^&\s;]*alert", // Callback with alert
            @"callback\s*=.*[;<>]", // Callback with dangerous chars
            @"[?&]callback=.*script", // Callback parameter injection
            
            // NoSQL Injection Detection
            @"db\.\w+\.(drop|remove|delete)", // MongoDB destructive operations
            @"\$where\s*:", // MongoDB $where operator
            @"\$regex\s*:", // MongoDB regex injection
            @";\s*db\.", // MongoDB command chaining
            @"""\s*;\s*return\s+(true|false)", // JavaScript return injection
            @"var\s+\w+\s*=", // JavaScript variable declaration
            @"this\.\w+\.match", // JavaScript this.property.match() injection
            @"\.match\s*\(/", // JavaScript match() with regex
            @"\{\s*\$ne\s*:", // MongoDB $ne operator injection
            @"\{\s*\$gt\s*:", // MongoDB $gt operator injection
            @"\{\s*\$lt\s*:", // MongoDB $lt operator injection
            @"\{\s*\$exists\s*:", // MongoDB $exists operator injection
            
            // Advanced Encoding Detection
            @"\\[0-7]{3}\\[0-7]{3}", // Octal encoding pattern
            @"fpevcg|nyreg|pbqr", // ROT13 encoded script/alert/code keywords (specific, not general)
            @"&#\d+;&#\d+;&#\d+;", // HTML entity encoding sequence (3+ consecutive entities)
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

            // Remove dangerous JavaScript protocols and event handlers
            input = RemoveEventHandlers(input);
            
            // Remove dangerous CSS expressions
            input = Regex.Replace(input, @"expression\s*\([^)]*\)", "", RegexOptions.IgnoreCase);
            
            // Remove data URIs that could contain malicious content
            input = Regex.Replace(input, @"data\s*:\s*[^;]*;[^,]*,", "", RegexOptions.IgnoreCase);

            // HTML encode to prevent XSS - this will encode <script> to &lt;script&gt;
            input = HttpUtility.HtmlEncode(input);

            // Additional encoding for commonly abused characters
            input = input.Replace("\"", "&quot;")
                        .Replace("'", "&#x27;")
                        .Replace("/", "&#x2F;");

            // Trim whitespace
            input = input.Trim();

            return input;
        }

        private string RemoveEventHandlers(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            string result = input;
            
            // Remove only dangerous event handlers but keep HTML structure
            result = Regex.Replace(result, @"on\w+\s*=\s*[""'][^""']*[""']", "", RegexOptions.IgnoreCase);
            result = Regex.Replace(result, @"on\w+\s*=\s*[^>\s]*", "", RegexOptions.IgnoreCase);
            
            // Remove dangerous protocols
            result = Regex.Replace(result, @"javascript\s*:", "", RegexOptions.IgnoreCase);
            result = Regex.Replace(result, @"vbscript\s*:", "", RegexOptions.IgnoreCase);

            return result;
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

        /// <summary>
        /// Sanitize input specifically for database storage with extra SQL injection protection
        /// </summary>
        public string SanitizeForDatabase(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Basic sanitization
            input = SanitizeInput(input);
            
            // Additional SQL injection protection (even though we use parameterized queries)
            input = input.Replace("'", "&#x27;")
                        .Replace("\"", "&quot;")
                        .Replace(";", "&#x3B;")
                        .Replace("--", "&#x2D;&#x2D;")
                        .Replace("/*", "&#x2F;&#x2A;")
                        .Replace("*/", "&#x2A;&#x2F;");

            return input;
        }

        /// <summary>
        /// Sanitize input specifically for HTML output with comprehensive XSS protection
        /// </summary>
        public string SanitizeForOutput(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Apply all sanitization techniques
            input = SanitizeInput(input);
            
            // Additional XSS protection for output
            input = input.Replace("javascript:", "")
                        .Replace("vbscript:", "")
                        .Replace("data:", "")
                        .Replace("about:", "");

            // Ensure no script execution contexts
            input = Regex.Replace(input, @"on\w+\s*=", "", RegexOptions.IgnoreCase);
            
            return input;
        }
    }
}