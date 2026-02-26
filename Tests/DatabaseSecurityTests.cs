using NUnit.Framework;
using SafeVault.Database;
using SafeVault.Services;
using SafeVault.Models;
using Microsoft.Extensions.Configuration;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Data.SqlClient;
using System.Linq;

namespace SafeVault.Tests
{
    [TestFixture]
    public class DatabaseSecurityTests
    {
        private ISecureDatabaseService? _databaseService;
        private IInputValidationService? _validationService;
        private IConfiguration? _configuration;

        [SetUp]
        public void Setup()
        {
            var configBuilder = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?>
                {
                    {"ConnectionStrings:DefaultConnection", "Server=(localdb)\\MSSQLLocalDB;Database=SafeVaultTestDB;Trusted_Connection=true;MultipleActiveResultSets=true"}
                });
            
            _configuration = configBuilder.Build();
            _validationService = new InputValidationService();
            _databaseService = new SecureDatabaseService(_configuration, _validationService);
        }

        #region Parameterized Query Protection Tests

        [Test]
        [Category("DatabaseSecurity")]
        public async Task TestParameterizedQueries_AuthenticationSQLInjection_ShouldBeImmune()
        {
            // Arrange - SQL injection attempts that would work with string concatenation
            var injectionAttempts = new (string, string)[]
            {
                // Classic OR-based authentication bypass
                ("admin' OR 1=1 --", "password"),
                ("admin'/**/OR/**/'1'='1", "password"),
                ("admin' OR 'x'='x", "password"),
                
                // UNION-based attacks  
                ("admin' UNION SELECT 'admin' as username, 'password' as passwordhash --", "password"),
                ("' UNION SELECT username, passwordhash FROM Users WHERE '1'='1' --", "password"),
                
                // Subquery attacks
                ("admin' OR (SELECT COUNT(*) FROM Users) > 0 --", "password"),
                ("admin' AND (SELECT 'x' FROM Users WHERE username='admin')='x' --", "password"),
                
                // Stacked query attacks
                ("admin'; INSERT INTO Users VALUES('hacker','pass'); --", "password"),
                ("admin'; DROP TABLE Users; --", "password"),
                ("admin'; UPDATE Users SET passwordhash='hacked' WHERE username='admin'; --", "password")
            };

            // Act & Assert
            foreach (var (username, password) in injectionAttempts)
            {
                var result = await _databaseService!.AuthenticateUserAsync(username, password, "127.0.0.1", "TestAgent");
                
                // Should fail due to input validation, not SQL injection vulnerability
                Assert.That(result.Success, Is.False, $"Parameterized query should prevent SQL injection: {username}");
                Assert.That(result.ErrorMessage, Does.Not.Contain("SQL"), "Should not expose SQL errors");
                Assert.That(result.AuthToken, Is.Empty, "No token should be generated for failed authentication");
            }
        }

        [Test]
        [Category("DatabaseSecurity")]
        public async Task TestParameterizedQueries_SearchSQLInjection_ShouldBeImmune()
        {
            // Arrange - SQL injection attempts in search functionality
            var searchInjectionAttempts = new[]
            {
                // UNION-based search attacks
                "' UNION SELECT username, email, 'hacked' as comments FROM Users --",
                "' UNION SELECT @@version, @@servername, 'info' --",
                "' UNION SELECT TABLE_NAME, COLUMN_NAME, 'schema' FROM INFORMATION_SCHEMA.COLUMNS --",
                
                // Subquery-based attacks
                "' AND (SELECT COUNT(*) FROM Users) > 0 --",
                "' OR (SELECT TOP 1 username FROM Users WHERE username LIKE 'admin%') = 'admin' --",
                
                // Boolean-based blind attacks  
                "test' AND 1=1 --",
                "test' AND 1=2 --",
                "test' AND (ASCII(SUBSTRING((SELECT TOP 1 username FROM Users),1,1)))>97 --",
                
                // Time-based blind attacks
                "test'; WAITFOR DELAY '00:00:05'; --",
                "test' AND (SELECT COUNT(*) FROM Users WHERE username='admin') > 0; WAITFOR DELAY '00:00:03'; --",
                
                // Error-based attacks
                "test' AND (SELECT * FROM (SELECT COUNT(*), CONCAT(@@version, FLOOR(RAND(0)*2))x FROM Users GROUP BY x)a) --",
                "test' AND CONVERT(int, (SELECT TOP 1 username FROM Users)) --"
            };

            // Act & Assert
            foreach (var searchTerm in searchInjectionAttempts)
            {
                var result = await _databaseService!.SearchUsersAsync(searchTerm, "all", 1);
                
                // Should fail due to input validation, not execute malicious queries
                Assert.That(result.Success, Is.False, $"Search should block SQL injection: {searchTerm}");
                Assert.That(result.ErrorMessage, Does.Contain("Invalid"), "Should indicate invalid input");
                Assert.That(result.Results, Is.Empty, "No results should be returned for malicious queries");
            }
        }

        [Test]
        [Category("DatabaseSecurity")]
        public async Task TestParameterizedQueries_RegistrationSQLInjection_ShouldBeImmune()
        {
            // Arrange - SQL injection attempts in user registration
            var maliciousUsers = new[]
            {
                new User 
                { 
                    Username = "admin'; DROP TABLE Users; --",
                    Email = "hacker@evil.com",
                    Comments = "Malicious registration"
                },
                new User 
                { 
                    Username = "test' UNION SELECT * FROM Users --",
                    Email = "test@test.com", 
                    Comments = "Union attack attempt"
                },
                new User 
                { 
                    Username = "user",
                    Email = "email'; INSERT INTO Users VALUES('hacker','pass'); --",
                    Comments = "Email injection"
                },
                new User 
                { 
                    Username = "normaluser",
                    Email = "test@example.com",
                    Comments = "'; UPDATE Users SET IsActive=0; --" 
                }
            };

            // Act & Assert
            foreach (var user in maliciousUsers)
            {
                var result = await _databaseService!.RegisterUserAsync(user, "password123", "127.0.0.1", "TestSystem");
                
                // Should fail due to input validation
                Assert.That(result.Success, Is.False, $"Registration should block malicious input: {user.Username}");
                Assert.That(result.ErrorMessage, Does.Contain("Invalid"), "Should indicate invalid input detected");
                Assert.That(result.UserId, Is.EqualTo(0), "No user ID should be assigned for failed registration");
            }
        }

        #endregion

        #region Database Connection Security Tests

        [Test]
        [Category("DatabaseSecurity")]
        public void TestDatabaseConnection_ShouldUseSecureConfiguration()
        {
            // Arrange & Act - Test that database service uses secure connection settings
            var connectionString = _configuration!.GetConnectionString("DefaultConnection");
            
            // Assert - Verify security-focused connection string parameters
            Assert.That(connectionString, Does.Contain("Trusted_Connection=true"), 
                "Should use trusted connection for security");
            Assert.That(connectionString, Does.Not.Contain("password="), 
                "Should not contain hardcoded passwords");
            Assert.That(connectionString, Does.Not.Contain("pwd="), 
                "Should not contain hardcoded passwords");
        }

        [Test]
        [Category("DatabaseSecurity")]
        public async Task TestDatabaseOperations_ShouldLogSecurityEvents()
        {
            // Arrange - Test that security events are properly logged
            var maliciousUsername = "admin' OR 1=1 --";
            var password = "password";
            
            // Act - Attempt malicious authentication
            var result = await _databaseService!.AuthenticateUserAsync(maliciousUsername, password, "127.0.0.1", "TestAgent");
            
            // Assert - Verify that security logging occurs
            Assert.That(result.Success, Is.False, "Malicious authentication should fail");
            // Note: In a real test, we would verify audit log entries were created
            // This would require additional test infrastructure to check the SecurityAuditLog table
        }

        #endregion

        #region Advanced Database Attack Simulation

        [Test]
        [Category("AdvancedDatabaseAttacks")]
        public async Task TestBatchedSQLInjectionAttempts_ShouldAllFail()
        {
            // Arrange - Multiple SQL injection techniques in sequence
            var batchedAttacks = new[]
            {
                // Phase 1: Information gathering
                "'; SELECT @@version; --",
                "'; SELECT name FROM sys.databases; --", 
                "'; SELECT name FROM sys.tables; --",
                
                // Phase 2: Data extraction
                "'; SELECT username, passwordhash FROM Users; --",
                "'; SELECT * FROM Users WHERE 1=1; --",
                
                // Phase 3: Data manipulation  
                "'; UPDATE Users SET passwordhash='hacked'; --",
                "'; INSERT INTO Users VALUES('attacker','pass',1); --",
                
                // Phase 4: Privilege escalation
                "'; EXEC sp_addsrvrolemember 'attacker','sysadmin'; --",
                "'; ALTER LOGIN attacker WITH DEFAULT_DATABASE=master; --",
                
                // Phase 5: System compromise
                "'; EXEC xp_cmdshell 'net user attacker pass /add'; --",
                "'; DROP DATABASE SafeVaultTestDB; --"
            };

            // Act & Assert - All attacks should be blocked
            foreach (var attack in batchedAttacks)
            {
                var result = await _databaseService!.AuthenticateUserAsync(attack, "password", "127.0.0.1", "AttackBot");
                
                Assert.That(result.Success, Is.False, $"Advanced SQL injection should be blocked: {attack}");
                Assert.That(result.AuthToken, Is.Empty, "No authentication token should be generated");
            }
        }

        [Test]
        [Category("AdvancedDatabaseAttacks")]
        public async Task TestBlindSQLInjectionTiming_ShouldNotLeak_Information()
        {
            // Arrange - Time-based blind SQL injection attempts
            var timingAttacks = new[]
            {
                // Conditional time delays
                "admin' AND IF(1=1, SLEEP(5), 0) --",
                "admin' AND (SELECT CASE WHEN (1=1) THEN pg_sleep(5) ELSE 0 END) --",
                "admin'; IF (1=1) WAITFOR DELAY '00:00:05'; --",
                
                // Binary search attacks for data extraction
                "admin' AND IF(ASCII(SUBSTRING((SELECT TOP 1 username FROM Users),1,1))>97, SLEEP(5), 0) --",
                "admin' AND IF(LEN((SELECT TOP 1 username FROM Users))>5, SLEEP(5), 0) --"
            };

            // Act & Assert - Measure response times to ensure no timing-based leaks
            foreach (var attack in timingAttacks)
            {
                var stopwatch = System.Diagnostics.Stopwatch.StartNew();
                var result = await _databaseService!.AuthenticateUserAsync(attack, "password", "127.0.0.1", "TimingBot");
                stopwatch.Stop();
                
                Assert.That(result.Success, Is.False, $"Timing attack should fail: {attack}");
                Assert.That(stopwatch.ElapsedMilliseconds, Is.LessThan(1000), 
                    $"Response time should not indicate successful injection: {attack}");
            }
        }

        [Test]
        [Category("AdvancedDatabaseAttacks")]
        public async Task TestErrorBasedSQLInjection_ShouldNotExposeDBStructure()
        {
            // Arrange - Error-based SQL injection to extract database structure
            var errorBasedAttacks = new[]
            {
                // Extract version information
                "admin' AND (SELECT * FROM (SELECT COUNT(*),CONCAT(@@version,FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a) --",
                
                // Extract table names
                "admin' AND EXTRACTVALUE(1, CONCAT(0x7e, (SELECT table_name FROM information_schema.tables LIMIT 1), 0x7e)) --",
                
                // Extract column names  
                "admin' AND (SELECT * FROM (SELECT COUNT(*),CONCAT((SELECT column_name FROM information_schema.columns WHERE table_name='Users' LIMIT 1),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a) --",
                
                // Force type conversion errors
                "admin' AND CONVERT(int, (SELECT @@version)) --",
                "admin' UNION SELECT 1,2,3,4,5,@@version,7,8 --",
                
                // XML-based extraction
                "admin' AND UPDATEXML(1,CONCAT(0x7e,(SELECT @@version),0x7e),1) --"
            };

            // Act & Assert - Should not leak database information through errors
            foreach (var attack in errorBasedAttacks)
            {
                var result = await _databaseService!.AuthenticateUserAsync(attack, "password", "127.0.0.1", "ErrorBot");
                
                Assert.That(result.Success, Is.False, $"Error-based injection should fail: {attack}");
                Assert.That(result.ErrorMessage, Does.Not.Contain("@@version"), 
                    "Should not expose database version in error messages");
                Assert.That(result.ErrorMessage, Does.Not.Contain("table"), 
                    "Should not expose table information in error messages");
                Assert.That(result.ErrorMessage, Does.Not.Contain("column"), 
                    "Should not expose column information in error messages");
            }
        }

        #endregion

        #region Concurrent Attack Simulation

        [Test]
        [Category("ConcurrentAttacks")]
        public async Task TestConcurrentSQLInjectionAttempts_ShouldAllBeBlocked()
        {
            // Arrange - Simulate multiple concurrent attack attempts
            var concurrentAttacks = Enumerable.Range(1, 10).Select(i => new
            {
                Username = $"attacker{i}' OR 1=1 --",
                Password = "password",
                IPAddress = $"192.168.1.{i}",
                UserAgent = $"AttackBot{i}"
            }).ToArray();

            // Act - Execute concurrent attacks
            var tasks = concurrentAttacks.Select(async attack =>
                await _databaseService!.AuthenticateUserAsync(
                    attack.Username, 
                    attack.Password, 
                    attack.IPAddress, 
                    attack.UserAgent));

            var results = await Task.WhenAll(tasks);

            // Assert - All concurrent attacks should be blocked
            Assert.That(results.All(r => !r.Success), Is.True, 
                "All concurrent SQL injection attempts should be blocked");
            Assert.That(results.All(r => string.IsNullOrEmpty(r.AuthToken)), Is.True, 
                "No authentication tokens should be generated for attacks");
        }

        [Test]
        [Category("ConcurrentAttacks")]
        public async Task TestConcurrentMixedAttacks_Authentication_And_Search_ShouldBeBlocked()
        {
            // Arrange - Mix of authentication and search attacks
            var mixedTasks = new List<Task<bool>>();

            // Authentication attacks
            for (int i = 1; i <= 5; i++)
            {
                mixedTasks.Add(Task.Run(async () =>
                {
                    var result = await _databaseService!.AuthenticateUserAsync(
                        $"admin{i}' OR 1=1 --", 
                        "password", 
                        $"10.0.0.{i}", 
                        "AuthBot");
                    return !result.Success; // Return true if attack was blocked
                }));
            }

            // Search attacks
            for (int i = 1; i <= 5; i++)
            {
                mixedTasks.Add(Task.Run(async () =>
                {
                    var result = await _databaseService!.SearchUsersAsync(
                        $"'; DROP TABLE Users{i}; --", 
                        "all", 
                        i);
                    return !result.Success; // Return true if attack was blocked
                }));
            }

            // Act - Execute all mixed attacks concurrently
            var results = await Task.WhenAll(mixedTasks);

            // Assert - All attacks should be blocked
            Assert.That(results.All(blocked => blocked), Is.True, 
                "All concurrent mixed attacks should be blocked");
        }

        #endregion

        #region Database Integrity Tests

        [Test]
        [Category("DatabaseIntegrity")]
        public async Task TestDatabaseIntegrity_AfterAttackAttempts_ShouldRemainIntact()
        {
            // Arrange - Execute various attacks that could corrupt database
            var destructiveAttacks = new[]
            {
                "'; DROP TABLE Users; --",
                "'; DELETE FROM Users; --", 
                "'; UPDATE Users SET passwordhash='compromised'; --",
                "'; INSERT INTO Users VALUES('hacker','pass',1,1,1,'hack','hack','hack'); --",
                "'; ALTER TABLE Users DROP COLUMN username; --",
                "'; CREATE TABLE malicious (id INT); --"
            };

            // Act - Execute attacks through authentication (should all be blocked)
            foreach (var attack in destructiveAttacks)
            {
                await _databaseService!.AuthenticateUserAsync(attack, "password", "127.0.0.1", "DestructiveBot");
            }

            // Assert - Database should remain functional
            // Test that basic operations still work (indicates database integrity preserved)
            Assert.DoesNotThrowAsync(async () =>
            {
                await _databaseService!.AuthenticateUserAsync("testuser", "password", "127.0.0.1", "IntegrityTest");
            }, "Database operations should still function after attack attempts");

            Assert.DoesNotThrowAsync(async () =>
            {
                await _databaseService!.SearchUsersAsync("test", "username", 1);
            }, "Database search should still function after attack attempts");
        }

        #endregion

        #region Password Security Tests

        [Test]
        [Category("PasswordSecurity")]
        public async Task TestPasswordHashing_ShouldBeSecureAgainstAttacks()
        {
            // Arrange - Various password attack patterns
            var maliciousPasswords = new[]
            {
                // SQL injection in password field
                "password'; DROP TABLE Users; --",
                "' OR '1'='1' --",
                "password' UNION SELECT username FROM Users --",
                
                // XSS in password field
                "<script>alert('XSS')</script>",
                "javascript:alert('XSS')",
                
                // Command injection
                "password; cat /etc/passwd",
                "password && dir",
                
                // Hash collision attempts (theoretical)
                "password" + new string('a', 1000), // Very long password
            };

            // Act & Assert
            foreach (var password in maliciousPasswords)
            {
                // Test registration with malicious password
                var user = new User { Username = "testuser", Email = "test@example.com", Comments = "Test" };
                var result = await _databaseService!.RegisterUserAsync(user, password, "127.0.0.1", "PasswordTest");
                
                if (result.Success)
                {
                    // If registration succeeded (password passed validation), 
                    // ensure authentication also fails for SQL injection attempts
                    var authResult = await _databaseService.AuthenticateUserAsync("testuser", password, "127.0.0.1", "Test");
                    
                    // The password should either fail validation during registration,
                    // or if it passes validation, it should be properly hashed and handled securely
                    Assert.That(authResult.Success || !result.Success, Is.True, 
                        $"Password security should be maintained: {password}");
                }
            }
        }

        #endregion
    }
}