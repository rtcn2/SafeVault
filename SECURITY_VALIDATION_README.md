# SafeVault - Secure Input Validation System

## Overview

SafeVault implements a comprehensive input validation and sanitization system to protect against various security threats including:

- **XSS (Cross-Site Scripting)** attacks
- **SQL Injection** attempts
- **HTML injection** and tag abuse
- **Control character** and null byte attacks
- **Path traversal** attempts
- **Unicode normalization** attacks

## Features

### 🛡️ Multi-Layer Security Validation

1. **Client-Side Validation**: Real-time input validation with immediate feedback
2. **Server-Side Validation**: Comprehensive server-side validation before processing
3. **Data Annotation Validation**: Model-level validation using custom attributes
4. **Input Sanitization**: Automatic cleaning and encoding of potentially harmful content

### 🔍 Detection Capabilities

The system detects and blocks:
- Script tags and JavaScript injections
- SQL keywords and injection patterns
- HTML tags and malformed markup
- Event handlers (onclick, onload, etc.)
- Control characters and null bytes
- Directory traversal patterns
- Unicode normalization attacks

## Architecture

### Core Components

#### 1. InputValidationService (`Services/InputValidationService.cs`)
```csharp
public interface IInputValidationService
{
    bool IsValidInput(string input);
    string SanitizeInput(string input);
    bool ContainsMaliciousContent(string input);
    string FilterHtmlTags(string input);
    bool IsValidEmail(string email);
    bool IsValidUsername(string username);
}
```

Main validation service that provides:
- Pattern-based malicious content detection
- HTML encoding and sanitization
- Email and username validation
- Real-time validation feedback

#### 2. Custom Validation Attributes (`Validation/SecurityValidationAttributes.cs`)

- **`[NoMaliciousContent]`**: Validates against known attack patterns
- **`[SafeHtml]`**: Ensures no HTML tags or scripts
- **`[SqlSafe]`**: Prevents SQL injection attempts

#### 3. User Model (`Models/User.cs`)
```csharp
public class User
{
    [Required]
    [StringLength(50, MinimumLength = 3)]
    [RegularExpression(@"^[a-zA-Z0-9_]+$")]
    [NoMaliciousContent]
    [SqlSafe]
    public string Username { get; set; }
    
    [Required]
    [EmailAddress]
    [NoMaliciousContent]
    public string Email { get; set; }
    
    [StringLength(500)]
    [SafeHtml]
    [NoMaliciousContent]
    [SqlSafe]
    public string? Comments { get; set; }
}
```

#### 4. Security Helpers (`Security/SecurityHelpers.cs`)

Additional security utilities:
- Secure hash generation
- Cryptographically secure random strings
- Unicode normalization
- Rate limiting helpers
- File upload validation

### Form Implementation (`Pages/Form.razor`)

The secure form provides:
- **Real-time validation** with immediate user feedback
- **Visual indicators** for potentially harmful content
- **Input sanitization preview** showing processed data
- **Comprehensive error handling** with user-friendly messages

## Usage Examples

### Basic Input Validation
```csharp
var validationService = new InputValidationService();

// Check if input is safe
bool isValid = validationService.IsValidInput(userInput);

// Sanitize input for safe storage
string sanitized = validationService.SanitizeInput(userInput);

// Check for malicious patterns
bool isMalicious = validationService.ContainsMaliciousContent(userInput);
```

### Model Validation
```csharp
var user = new User 
{
    Username = "john_doe",
    Email = "john@example.com",
    Comments = "This is a safe comment"
};

var context = new ValidationContext(user);
var results = new List<ValidationResult>();
bool isValid = Validator.TryValidateObject(user, context, results, true);
```

## Security Tests

Comprehensive test suite (`Tests/ComprehensiveInputValidationTests.cs`) validates:

### SQL Injection Protection
```csharp
var maliciousInputs = new[]
{
    "'; DROP TABLE Users; --",
    "admin' OR '1'='1",
    "' UNION SELECT * FROM Users --"
};
```

### XSS Protection
```csharp
var xssInputs = new[]
{
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "javascript:alert('XSS')"
};
```

### Valid Input Acceptance
Ensures legitimate inputs pass validation without false positives.

## Installation & Setup

1. **Register the validation service** in `Program.cs`:
```csharp
builder.Services.AddScoped<IInputValidationService, InputValidationService>();
```

2. **Use the secure form** by navigating to `/form`

3. **Run tests** to verify security measures:
```powershell
dotnet test
```

## Attack Mitigation

| Attack Type | Mitigation Strategy |
|-------------|-------------------|
| XSS | HTML encoding, script tag filtering, event handler detection |
| SQL Injection | SQL keyword detection, parameterized queries, pattern matching |
| HTML Injection | Tag filtering, safe HTML validation |
| Control Characters | Character filtering, normalization |
| Path Traversal | Directory traversal pattern detection |
| Unicode Attacks | Unicode normalization, category filtering |

## Security Best Practices

1. **Defense in Depth**: Multiple validation layers (client + server)
2. **Whitelist Approach**: Allow known good patterns rather than blocking known bad
3. **Input Sanitization**: Clean data before storage/processing
4. **Output Encoding**: Encode data when displaying to users
5. **Regular Updates**: Keep validation patterns updated with new threats

## Monitoring & Logging

The system includes security violation logging:
```csharp
SecurityHelpers.LogSecurityViolation("XSS_ATTEMPT", maliciousInput, userAgent);
```

Monitor logs for:
- Repeated validation failures
- Suspicious input patterns
- Potential attack attempts

## Future Enhancements

- [ ] Integration with external threat intelligence feeds
- [ ] Machine learning-based anomaly detection
- [ ] Advanced Unicode attack protection
- [ ] Content Security Policy (CSP) integration
- [ ] Rate limiting and CAPTCHA integration

## License

This project is for educational and demonstration purposes. Use responsibly and adapt to your specific security requirements.

---

**⚠️ Important**: This validation system provides strong protection but should be part of a comprehensive security strategy including secure coding practices, regular security audits, and keeping dependencies updated.