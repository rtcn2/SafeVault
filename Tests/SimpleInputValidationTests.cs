using NUnit.Framework;
using SafeVault.Services;
using SafeVault.Models;
using System.ComponentModel.DataAnnotations;

[TestFixture]
public class SimpleInputValidationTests
{
    private InputValidationService? _validationService;

    [SetUp]
    public void Setup()
    {
        _validationService = new InputValidationService();
    }

    [Test]
    public void TestSQLInjectionDetection()
    {
        var maliciousInput = "'; DROP TABLE Users; --";
        
        var isValid = _validationService!.IsValidInput(maliciousInput);
        var containsMalicious = _validationService.ContainsMaliciousContent(maliciousInput);
        
        Assert.That(isValid, Is.False, "SQL injection should be detected");
        Assert.That(containsMalicious, Is.True, "Malicious content should be flagged");
    }

    [Test]
    public void TestXSSDetection()
    {
        var xssInput = "<script>alert('XSS')</script>";
        
        var isValid = _validationService!.IsValidInput(xssInput);
        var containsMalicious = _validationService.ContainsMaliciousContent(xssInput);
        
        Assert.That(isValid, Is.False, "XSS should be detected");
        Assert.That(containsMalicious, Is.True, "Malicious content should be flagged");
    }

    [Test]
    public void TestValidInput()
    {
        var validInput = "john_doe123";
        
        var isValid = _validationService!.IsValidInput(validInput);
        var containsMalicious = _validationService.ContainsMaliciousContent(validInput);
        
        Assert.That(isValid, Is.True, "Valid input should pass");
        Assert.That(containsMalicious, Is.False, "Valid input should not be flagged");
    }

    [Test]
    public void TestInputSanitization()
    {
        var dirtyInput = "<script>alert('xss')</script>Hello";
        var sanitized = _validationService!.SanitizeInput(dirtyInput);
        
        Assert.That(sanitized, Does.Contain("&lt;script&gt;"), "Script should be HTML encoded");
        Assert.That(sanitized, Does.Not.Contain("<script>"), "Raw script should be removed");
    }

    [Test]
    public void TestUsernameValidation()
    {
        Assert.That(_validationService!.IsValidUsername("user123"), Is.True, "Valid username should pass");
        Assert.That(_validationService.IsValidUsername("user@domain"), Is.False, "Invalid username should fail");
        Assert.That(_validationService.IsValidUsername("ab"), Is.False, "Short username should fail");
    }

    [Test]
    public void TestEmailValidation()
    {
        Assert.That(_validationService!.IsValidEmail("user@example.com"), Is.True, "Valid email should pass");
        Assert.That(_validationService.IsValidEmail("invalid-email"), Is.False, "Invalid email should fail");
    }
}