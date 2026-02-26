using NUnit.Framework;
using SafeVault.Database;
using SafeVault.Services;
using SafeVault.Models;
using Microsoft.Extensions.Configuration;
using System.Data.SqlClient;

[TestFixture]
public class SecureDatabaseTests
{
    private ISecureDatabaseService? _databaseService;
    private IInputValidationService? _validationService;
    private IConfiguration? _configuration;

    [SetUp]
    public void Setup()
    {
        // Create in-memory configuration for testing
        var configBuilder = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                {"ConnectionStrings:DefaultConnection", "Server=(localdb)\\MSSQLLocalDB;Database=SafeVaultTestDB;Trusted_Connection=true;MultipleActiveResultSets=true"}
            });
        
        _configuration = configBuilder.Build();
        _validationService = new InputValidationService();
        _databaseService = new SecureDatabaseService(_configuration, _validationService);
    }

    [Test]
    public async Task RegisterUserAsync_WithValidData_ShouldSucceed()
    {
        // Arrange
        var user = new User
        {
            Username = "testuser123",
            Email = "test@example.com",
            Comments = "Test user registration"
        };
        var password = "SecurePassword123!";
        var ipAddress = "192.168.1.1";
        var createdBy = "System";

        // Act
        var result = await _databaseService!.RegisterUserAsync(user, password, ipAddress, createdBy);

        // Assert
        Assert.That(result.Success, Is.True, "User registration should succeed");
        Assert.That(result.UserId, Is.GreaterThan(0), "User ID should be assigned");
        Assert.That(result.ErrorMessage, Is.Empty, "No error message should be present");
    }

    [Test]
    public async Task RegisterUserAsync_WithMaliciousInput_ShouldFail()
    {
        // Arrange
        var maliciousUser = new User
        {
            Username = "'; DROP TABLE Users; --",
            Email = "hacker@evil.com",
            Comments = "<script>alert('xss')</script>"
        };
        var password = "password123";
        var ipAddress = "192.168.1.1";
        var createdBy = "System";

        // Act
        var result = await _databaseService!.RegisterUserAsync(maliciousUser, password, ipAddress, createdBy);

        // Assert
        Assert.That(result.Success, Is.False, "Registration with malicious input should fail");
        Assert.That(result.ErrorMessage, Does.Contain("Invalid input"), "Should indicate invalid input");
    }

    [Test]
    public async Task AuthenticateUserAsync_WithValidCredentials_ShouldSucceed()
    {
        // Arrange
        await RegisterTestUser();
        var username = "validuser";
        var password = "ValidPassword123!";
        var ipAddress = "192.168.1.1";
        var userAgent = "TestBrowser";

        // Act
        var result = await _databaseService!.AuthenticateUserAsync(username, password, ipAddress, userAgent);

        // Assert
        Assert.That(result.Success, Is.True, "Authentication should succeed");
        Assert.That(result.Username, Is.EqualTo(username), "Username should match");
        Assert.That(result.AuthToken, Is.Not.Empty, "Auth token should be generated");
    }

    [Test]
    public async Task AuthenticateUserAsync_WithSQLInjectionAttempt_ShouldFail()
    {
        // Arrange
        var maliciousUsername = "admin' OR '1'='1' --";
        var password = "anypassword";
        var ipAddress = "192.168.1.1";
        var userAgent = "TestBrowser";

        // Act
        var result = await _databaseService!.AuthenticateUserAsync(maliciousUsername, password, ipAddress, userAgent);

        // Assert
        Assert.That(result.Success, Is.False, "SQL injection attempt should fail");
        Assert.That(result.ErrorMessage, Does.Contain("Invalid credentials"), "Should return generic error message");
    }

    [Test]
    public async Task SearchUsersAsync_WithValidSearchTerm_ShouldReturnResults()
    {
        // Arrange
        await RegisterTestUser();
        var searchTerm = "valid";
        var searchType = "username";
        var userId = 1;

        // Act
        var result = await _databaseService!.SearchUsersAsync(searchTerm, searchType, userId);

        // Assert
        Assert.That(result.Success, Is.True, "Search should succeed");
        Assert.That(result.Results, Is.Not.Empty, "Should return search results");
    }

    [Test]
    public async Task SearchUsersAsync_WithSQLInjectionInSearchTerm_ShouldBeSafe()
    {
        // Arrange
        await RegisterTestUser();
        var maliciousSearchTerm = "'; DROP TABLE Users; SELECT * FROM Users WHERE '1'='1";
        var searchType = "all";
        var userId = 1;

        // Act
        var result = await _databaseService!.SearchUsersAsync(maliciousSearchTerm, searchType, userId);

        // Assert
        Assert.That(result.Success, Is.False, "Malicious search should be blocked");
        Assert.That(result.ErrorMessage, Does.Contain("Invalid"), "Should indicate invalid search term");
    }

    [Test]
    public async Task SearchUsersAsync_WithXSSInSearchTerm_ShouldBeSafe()
    {
        // Arrange
        await RegisterTestUser();
        var xssSearchTerm = "<script>alert('xss')</script>";
        var searchType = "all";
        var userId = 1;

        // Act
        var result = await _databaseService!.SearchUsersAsync(xssSearchTerm, searchType, userId);

        // Assert
        Assert.That(result.Success, Is.False, "XSS in search should be blocked");
        Assert.That(result.ErrorMessage, Does.Contain("Invalid"), "Should indicate invalid search term");
    }

    [Test]
    public async Task ChangePasswordAsync_WithValidPasswords_ShouldSucceed()
    {
        // Arrange
        var userId = await RegisterTestUser();
        var currentPassword = "ValidPassword123!";
        var newPassword = "NewSecurePassword456!";

        // Act
        var result = await _databaseService!.ChangePasswordAsync(userId, currentPassword, newPassword);

        // Assert
        Assert.That(result, Is.True, "Password change should succeed");

        // Verify new password works
        var authResult = await _databaseService.AuthenticateUserAsync("validuser", newPassword, "127.0.0.1", "Test");
        Assert.That(authResult.Success, Is.True, "Authentication with new password should work");
    }

    [Test]
    public async Task LockUserAccountAsync_ShouldPreventLogin()
    {
        // Arrange
        var userId = await RegisterTestUser();
        var reason = "Security test - locking account";

        // Act
        var lockResult = await _databaseService!.LockUserAccountAsync(userId, reason);
        var authResult = await _databaseService.AuthenticateUserAsync("validuser", "ValidPassword123!", "127.0.0.1", "Test");

        // Assert
        Assert.That(lockResult, Is.True, "Account lock should succeed");
        Assert.That(authResult.Success, Is.False, "Authentication should fail for locked account");
        Assert.That(authResult.ErrorMessage, Does.Contain("locked"), "Should indicate account is locked");
    }

    [Test]
    public async Task LogSecurityEventAsync_ShouldRecordEvent()
    {
        // Arrange
        var userId = 1;
        var action = "TEST_ACTION";
        var details = "Test security event logging";
        var ipAddress = "192.168.1.1";
        var success = true;

        // Act
        var result = await _databaseService!.LogSecurityEventAsync(userId, action, details, ipAddress, success);

        // Assert
        Assert.That(result, Is.True, "Security event logging should succeed");
    }

    [Test]
    public async Task ParameterizedQueries_ShouldPreventSQLInjection()
    {
        // This test verifies that even if malicious input gets through validation,
        // the parameterized queries will prevent SQL injection

        // Arrange
        var maliciousInputs = new[]
        {
            "'; DROP TABLE Users; --",
            "admin' OR '1'='1",
            "' UNION SELECT password FROM Users --",
            "'; INSERT INTO Users (Username) VALUES ('hacker'); --",
            "user'; UPDATE Users SET IsActive=0; --"
        };

        // Act & Assert
        foreach (var maliciousInput in maliciousInputs)
        {
            // Test authentication
            var authResult = await _databaseService!.AuthenticateUserAsync(maliciousInput, "password", "127.0.0.1", "Test");
            Assert.That(authResult.Success, Is.False, $"SQL injection should not succeed: {maliciousInput}");

            // Test search  
            var searchResult = await _databaseService.SearchUsersAsync(maliciousInput, "username", 1);
            // Note: Search might succeed but should not execute malicious SQL
            // The key is that no data should be corrupted or unauthorized access granted
        }
    }

    [Test]
    public void PasswordHashing_ShouldBeSecure()
    {
        // This test verifies password hashing implementation
        var password = "TestPassword123!";
        var salt1 = "randomsalt1";
        var salt2 = "randomsalt2";

        // Use reflection to access private HashPassword method for testing
        var method = typeof(SecureDatabaseService).GetMethod("HashPassword", 
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);

        var hash1a = method?.Invoke(null, new object[] { password, salt1 });
        var hash1b = method?.Invoke(null, new object[] { password, salt1 });
        var hash2 = method?.Invoke(null, new object[] { password, salt2 });

        Assert.That(hash1a, Is.EqualTo(hash1b), "Same password and salt should produce same hash");
        Assert.That(hash1a, Is.Not.EqualTo(hash2), "Different salts should produce different hashes");
        Assert.That(hash1a?.ToString()?.Length, Is.GreaterThan(20), "Hash should be sufficiently long");
    }

    [Test]
    public async Task ConcurrentAuthentication_ShouldBeSafe()
    {
        // Test concurrent authentication attempts to ensure thread safety
        await RegisterTestUser();
        
        var tasks = new List<Task<AuthenticationResult>>();
        
        // Create 10 concurrent authentication attempts
        for (int i = 0; i < 10; i++)
        {
            tasks.Add(_databaseService!.AuthenticateUserAsync("validuser", "ValidPassword123!", "127.0.0.1", "Test"));
        }

        var results = await Task.WhenAll(tasks);

        // All should succeed since credentials are valid
        Assert.That(results.All(r => r.Success), Is.True, "All concurrent authentications should succeed");
        
        // All should have unique tokens
        var tokens = results.Select(r => r.AuthToken).ToList();
        Assert.That(tokens.Distinct().Count(), Is.EqualTo(tokens.Count), "All auth tokens should be unique");
    }

    private async Task<int> RegisterTestUser()
    {
        var user = new User
        {
            Username = "validuser",
            Email = "valid@example.com",
            Comments = "Test user for security testing"
        };

        var result = await _databaseService!.RegisterUserAsync(user, "ValidPassword123!", "127.0.0.1", "TestSetup");
        
        if (!result.Success)
            throw new InvalidOperationException($"Failed to register test user: {result.ErrorMessage}");
            
        return result.UserId;
    }

    [TearDown]
    public void Cleanup()
    {
        // Clean up test data
        // In a real test environment, you would clean up the test database
        _databaseService = null;
        _validationService = null;
        _configuration = null;
    }
}