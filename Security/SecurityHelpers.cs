using System.Security.Cryptography;
using System.Text;

namespace SafeVault.Security
{
    public static class SecurityHelpers
    {
        /// <summary>
        /// Generates a secure hash of the input string using SHA-256
        /// </summary>
        public static string GenerateHash(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            using var sha256 = SHA256.Create();
            var hashedBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(input));
            return Convert.ToBase64String(hashedBytes);
        }

        /// <summary>
        /// Generates a cryptographically secure random string for use as tokens, IDs, etc.
        /// </summary>
        public static string GenerateSecureRandomString(int length = 32)
        {
            const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            using var rng = RandomNumberGenerator.Create();
            var bytes = new byte[length];
            rng.GetBytes(bytes);
            
            return new string(bytes.Select(b => chars[b % chars.Length]).ToArray());
        }

        /// <summary>
        /// Validates that a string contains only safe, printable ASCII characters
        /// </summary>
        public static bool IsAsciiSafe(string input)
        {
            if (string.IsNullOrEmpty(input))
                return true;

            return input.All(c => c >= 32 && c <= 126);
        }

        /// <summary>
        /// Removes or replaces potentially dangerous Unicode characters
        /// </summary>
        public static string NormalizeUnicode(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Normalize to remove potentially malicious Unicode sequences
            input = input.Normalize(NormalizationForm.FormC);
            
            // Remove or replace dangerous Unicode categories
            var sb = new StringBuilder();
            foreach (char c in input)
            {
                var category = char.GetUnicodeCategory(c);
                
                // Allow most categories but filter out dangerous ones
                if (category != System.Globalization.UnicodeCategory.Format &&
                    category != System.Globalization.UnicodeCategory.Control &&
                    category != System.Globalization.UnicodeCategory.OtherNotAssigned &&
                    category != System.Globalization.UnicodeCategory.PrivateUse &&
                    category != System.Globalization.UnicodeCategory.Surrogate)
                {
                    sb.Append(c);
                }
            }
            
            return sb.ToString();
        }

        /// <summary>
        /// Validates input length and prevents buffer overflow attacks
        /// </summary>
        public static bool IsValidLength(string input, int maxLength)
        {
            return input?.Length <= maxLength;
        }

        /// <summary>
        /// Checks for common directory traversal patterns
        /// </summary>
        public static bool ContainsPathTraversal(string input)
        {
            if (string.IsNullOrEmpty(input))
                return false;

            var dangerousPatterns = new[]
            {
                "../", "..\\", "..", "%2e%2e", "%252e%252e", 
                "..%2f", "..%5c", "%2e%2e%2f", "%2e%2e%5c"
            };

            return dangerousPatterns.Any(pattern => 
                input.Contains(pattern, StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>
        /// Logs security violations for monitoring purposes
        /// </summary>
        public static void LogSecurityViolation(string violationType, string input, string userAgent = "")
        {
            var timestamp = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss UTC");
            var logEntry = $"[{timestamp}] SECURITY VIOLATION: {violationType} | Input: {input?.Substring(0, Math.Min(input.Length, 100))} | UserAgent: {userAgent}";
            
            // In a real application, you would use a proper logging framework
            // For now, we'll use console output
            Console.WriteLine(logEntry);
            
            // You could also log to file, database, or external monitoring service
            // File.AppendAllText("security_violations.log", logEntry + Environment.NewLine);
        }

        /// <summary>
        /// Rate limiting helper to prevent brute force attacks
        /// </summary>
        public static Dictionary<string, DateTime> LastAttempts = new();
        
        public static bool IsRateLimited(string identifier, TimeSpan cooldown)
        {
            if (!LastAttempts.ContainsKey(identifier))
            {
                LastAttempts[identifier] = DateTime.UtcNow;
                return false;
            }

            if (DateTime.UtcNow - LastAttempts[identifier] < cooldown)
            {
                return true;
            }

            LastAttempts[identifier] = DateTime.UtcNow;
            return false;
        }

        /// <summary>
        /// Validates file upload safety
        /// </summary>
        public static bool IsValidFileType(string fileName, string[] allowedExtensions)
        {
            if (string.IsNullOrEmpty(fileName))
                return false;

            var extension = Path.GetExtension(fileName).ToLowerInvariant();
            return allowedExtensions.Contains(extension);
        }
    }
}