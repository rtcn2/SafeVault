using System.ComponentModel.DataAnnotations;
using SafeVault.Services;

namespace SafeVault.Validation
{
    public class NoMaliciousContentAttribute : ValidationAttribute
    {
        public override bool IsValid(object? value)
        {
            if (value == null || string.IsNullOrEmpty(value.ToString()))
                return true;

            var validationService = new InputValidationService();
            return validationService.IsValidInput(value.ToString()!);
        }

        public override string FormatErrorMessage(string name)
        {
            return $"{name} contains potentially harmful content and is not allowed.";
        }
    }

    public class SafeHtmlAttribute : ValidationAttribute
    {
        public override bool IsValid(object? value)
        {
            if (value == null || string.IsNullOrEmpty(value.ToString()))
                return true;

            var input = value.ToString()!;
            var validationService = new InputValidationService();
            
            // Check if contains HTML tags or malicious content
            var filteredInput = validationService.FilterHtmlTags(input);
            return filteredInput == input && validationService.IsValidInput(input);
        }

        public override string FormatErrorMessage(string name)
        {
            return $"{name} cannot contain HTML tags or scripts.";
        }
    }

    public class SqlSafeAttribute : ValidationAttribute
    {
        private readonly string[] _sqlKeywords = {
            "select", "insert", "update", "delete", "drop", "create", "alter",
            "exec", "execute", "union", "or", "and", "where", "from", "into",
            "values", "set", "declare", "cast", "convert", "having", "group",
            "order", "by", "asc", "desc"
        };

        public override bool IsValid(object? value)
        {
            if (value == null || string.IsNullOrEmpty(value.ToString()))
                return true;

            var input = value.ToString()!.ToLowerInvariant();
            
            // Check for SQL injection patterns
            return !_sqlKeywords.Any(keyword => 
                input.Contains($" {keyword} ") || 
                input.StartsWith($"{keyword} ") || 
                input.EndsWith($" {keyword}") ||
                input.Contains($";{keyword}") ||
                input.Contains($"'{keyword}") ||
                input.Contains($"\"{keyword}"));
        }

        public override string FormatErrorMessage(string name)
        {
            return $"{name} contains potentially dangerous SQL keywords.";
        }
    }
}