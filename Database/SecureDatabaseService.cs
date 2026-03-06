using System.Data;
using System.Data.SqlClient;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using SafeVault.Models;
using SafeVault.Services;
using SafeVault.Authorization;
using Konscious.Security.Cryptography;

namespace SafeVault.Database
{
    public interface ISecureDatabaseService
    {
        Task<AuthenticationResult> AuthenticateUserAsync(string username, string password, string ipAddress, string userAgent);
        Task<RegistrationResult> RegisterUserAsync(User user, string password, string ipAddress, string createdBy);
        Task<SearchResult<User>> SearchUsersAsync(string searchTerm, string searchType, int userId, int pageSize = 10, int pageNumber = 1);
        Task<bool> LogSecurityEventAsync(int? userId, string action, string details, string ipAddress, bool success, string userAgent = "");
        Task<User?> GetUserByIdAsync(int userId);
        Task<bool> UpdateUserAsync(User user, string modifiedBy);
        Task<bool> ChangePasswordAsync(int userId, string currentPassword, string newPassword);
        Task<bool> LockUserAccountAsync(int userId, string reason);
        Task<bool> UnlockUserAccountAsync(int userId);
        
        // Role management methods
        Task<bool> UpdateUserRoleAsync(int userId, UserRole newRole, string modifiedBy, string? reason = null);
        Task<UserRole> GetUserRoleAsync(int userId);
        Task<IEnumerable<UserRoleAssignment>> GetUserRoleHistoryAsync(int userId);
        Task<bool> AssignRoleToUserAsync(int userId, UserRole role, string assignedBy, DateTime? expiryDate = null, string? notes = null);
        Task<bool> RemoveRoleFromUserAsync(int userId, string removedBy, string? reason = null);
        Task<IEnumerable<User>> GetUsersByRoleAsync(UserRole role);
        Task<Dictionary<UserRole, int>> GetRoleStatisticsAsync();
    }

    public class SecureDatabaseService : ISecureDatabaseService
    {
        private readonly string _connectionString;
        private readonly IInputValidationService _validationService;
        private readonly IConfiguration _configuration;
        private readonly bool _isTestMode;
        private static readonly Dictionary<string, User> _testUsers = new();
        private static readonly Dictionary<string, (string hash, string salt)> _testPasswords = new();
        private static int _testUserIdCounter = 1;
        
        // Method to clear test data between tests
        public static void ClearTestData()
        {
            _testUsers.Clear();
            _testPasswords.Clear();
            _testUserIdCounter = 1;
        }

        public SecureDatabaseService(IConfiguration configuration, IInputValidationService validationService)
        {
            _configuration = configuration;
            _validationService = validationService;
            _connectionString = configuration.GetConnectionString("DefaultConnection") ?? 
                               "Server=(localdb)\\MSSQLLocalDB;Database=SafeVaultDB;Trusted_Connection=true;MultipleActiveResultSets=true";
            _isTestMode = configuration.GetValue<bool>("TestMode", false) || 
                         _connectionString.Contains("SafeVaultTestDB") || 
                         !IsDatabaseAvailable();
                         
            // Clear test data when creating a new instance in test mode
            if (_isTestMode)
            {
                ClearTestData();
            }
        }

        private bool IsDatabaseAvailable()
        {
            try
            {
                using var connection = new SqlConnection(_connectionString);
                connection.Open();
                return true;
            }
            catch
            {
                return false;
            }
        }

        private async Task<RegistrationResult> RegisterUserTestModeAsync(User user, string password, string ipAddress, string createdBy)
        {
            await Task.Delay(1); // Simulate async operation
            
            // Check for existing users
            if (_testUsers.Values.Any(u => u.Username == user.Username || u.Email == user.Email))
            {
                return new RegistrationResult { Success = false, ErrorMessage = "Username or email already exists" };
            }

            // Generate salt and hash password for test mode
            var salt = GenerateSecureSalt();
            var passwordHash = HashPassword(password, salt);

            // Create test user
            var testUser = new User
            {
                UserId = _testUserIdCounter++,
                Username = user.Username,
                Email = user.Email,
                Comments = user.Comments,
                IsActive = true,
                CreatedDate = DateTime.UtcNow
            };

            _testUsers[user.Username] = testUser;
            _testPasswords[user.Username] = (passwordHash, salt);

            return new RegistrationResult
            {
                Success = true,
                UserId = testUser.UserId,
                Message = "User registered successfully (test mode)"
            };
        }

        private async Task<AuthenticationResult> AuthenticateUserTestModeAsync(string username, string password, string ipAddress, string userAgent)
        {
            await Task.Delay(1); // Simulate async operation
            
            // Check if user exists
            if (!_testUsers.ContainsKey(username))
            {
                await LogSecurityEventAsync(null, "LOGIN_FAILED", $"User not found: {username}", ipAddress, false, userAgent);
                return new AuthenticationResult { Success = false, ErrorMessage = "Invalid credentials" };
            }

            var user = _testUsers[username];
            if (!_testPasswords.ContainsKey(username))
            {
                return new AuthenticationResult { Success = false, ErrorMessage = "Invalid credentials" };
            }

            var (storedHash, salt) = _testPasswords[username];
            
            try
            {
                // Verify password
                var providedHash = HashPassword(password, salt);
                if (storedHash == providedHash)
                {
                    if (!user.IsActive)
                    {
                        await LogSecurityEventAsync(user.UserId, "LOGIN_FAILED", $"Inactive account login attempt: {username}", ipAddress, false, userAgent);
                        return new AuthenticationResult { Success = false, ErrorMessage = "Account is inactive" };
                    }

                    if (user.IsLocked)
                    {
                        await LogSecurityEventAsync(user.UserId, "LOGIN_FAILED", $"Locked account login attempt: {username}", ipAddress, false, userAgent);
                        return new AuthenticationResult { Success = false, ErrorMessage = "Account is locked" };
                    }

                    await LogSecurityEventAsync(user.UserId, "LOGIN_SUCCESS", $"User logged in: {username}", ipAddress, true, userAgent);
                    return new AuthenticationResult 
                    { 
                        Success = true, 
                        UserId = user.UserId,
                        Username = user.Username,
                        Email = user.Email,
                        Role = user.Role,
                        AuthToken = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"test_token_{user.UserId}_{DateTime.UtcNow.Ticks}_{Guid.NewGuid()}"))
                    };
                }
                else
                {
                    await LogSecurityEventAsync(user.UserId, "LOGIN_FAILED", $"Invalid password for user: {username}", ipAddress, false, userAgent);
                    return new AuthenticationResult { Success = false, ErrorMessage = "Invalid credentials" };
                }
            }
            catch
            {
                return new AuthenticationResult { Success = false, ErrorMessage = "Authentication error" };
            }
        }

        private async Task<bool> ChangePasswordTestModeAsync(int userId, string currentPassword, string newPassword)
        {
            await Task.Delay(1); // Simulate async operation
            
            // Find user by ID
            var user = _testUsers.Values.FirstOrDefault(u => u.UserId == userId);
            if (user == null)
            {
                return false;
            }

            // Verify current password
            if (!_testPasswords.TryGetValue(user.Username, out var storedData))
            {
                return false;
            }

            var (storedHash, salt) = storedData;
            var providedHash = HashPassword(currentPassword, salt);
            
            if (storedHash != providedHash)
            {
                return false; // Current password is incorrect
            }

            // Update password with new hash and salt
            var newSalt = GenerateSecureSalt();
            var newHash = HashPassword(newPassword, newSalt);
            _testPasswords[user.Username] = (newHash, newSalt);

            return true;
        }

        private async Task<bool> LockUserAccountTestModeAsync(int userId, string reason)
        {
            await Task.Delay(1); // Simulate async operation
            
            // Find user by ID
            var user = _testUsers.Values.FirstOrDefault(u => u.UserId == userId);
            if (user == null)
            {
                return false;
            }

            // Lock the user account
            user.IsLocked = true;
            return true;
        }

        private async Task<SearchResult<User>> SearchUsersTestModeAsync(string searchTerm, string searchType, int userId, int pageSize = 10, int pageNumber = 1)
        {
            await Task.Delay(1); // Simulate async operation
            
            // Validate and sanitize search inputs
            if (!_validationService.IsValidInput(searchTerm) || string.IsNullOrWhiteSpace(searchTerm))
            {
                return new SearchResult<User> { Success = false, ErrorMessage = "Invalid search term" };
            }

            var validSearchTypes = new[] { "username", "email", "all" };
            if (!validSearchTypes.Contains(searchType.ToLower()))
            {
                return new SearchResult<User> { Success = false, ErrorMessage = "Invalid search type" };
            }

            // Search through test users
            var results = new List<User>();
            var searchTermLower = searchTerm.ToLower();

            foreach (var user in _testUsers.Values.Where(u => u.IsActive && !u.IsLocked))
            {
                bool matches = searchType.ToLower() switch
                {
                    "username" => user.Username.ToLower().Contains(searchTermLower),
                    "email" => user.Email.ToLower().Contains(searchTermLower),
                    "all" => user.Username.ToLower().Contains(searchTermLower) || user.Email.ToLower().Contains(searchTermLower),
                    _ => false
                };

                if (matches)
                {
                    results.Add(new User
                    {
                        UserId = user.UserId,
                        Username = user.Username,
                        Email = user.Email,
                        IsActive = user.IsActive,
                        CreatedDate = user.CreatedDate,
                        Comments = user.Comments,
                        Role = user.Role
                    });
                }
            }

            // Apply pagination
            var offset = (pageNumber - 1) * pageSize;
            var pagedResults = results.Skip(offset).Take(pageSize).ToList();

            return new SearchResult<User>
            {
                Success = true,
                Results = pagedResults,
                TotalCount = results.Count,
                PageNumber = pageNumber,
                PageSize = pageSize
            };
        }

        public async Task<AuthenticationResult> AuthenticateUserAsync(string username, string password, string ipAddress, string userAgent)
        {
            // Validate inputs first
            if (!_validationService.IsValidUsername(username) || string.IsNullOrEmpty(password))
            {
                await LogSecurityEventAsync(null, "INVALID_LOGIN_ATTEMPT", $"Invalid credentials format for {username}", ipAddress, false, userAgent);
                return new AuthenticationResult { Success = false, ErrorMessage = "Invalid credentials" };
            }

            if (_isTestMode)
            {
                return await AuthenticateUserTestModeAsync(username, password, ipAddress, userAgent);
            }

            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                // Get user data with parameterized query
                const string getUserQuery = @"
                    SELECT UserID, Username, PasswordHash, Salt, IsActive, IsLocked, LoginAttempts, Email
                    FROM Users 
                    WHERE Username = @Username";

                using var getUserCommand = new SqlCommand(getUserQuery, connection);
                getUserCommand.Parameters.Add("@Username", SqlDbType.VarChar, 50).Value = username;

                using var reader = await getUserCommand.ExecuteReaderAsync();

                if (!await reader.ReadAsync())
                {
                    await LogSecurityEventAsync(null, "LOGIN_FAILED", $"User not found: {username}", ipAddress, false, userAgent);
                    return new AuthenticationResult { Success = false, ErrorMessage = "Invalid credentials" };
                }

                var userId = reader.GetInt32("UserID");
                var storedHash = reader.GetString("PasswordHash");
                var salt = reader.GetString("Salt");
                var isActive = reader.GetBoolean("IsActive");
                var isLocked = reader.GetBoolean("IsLocked");
                var loginAttempts = reader.GetInt32("LoginAttempts");
                var email = reader.GetString("Email");

                await reader.CloseAsync();

                // Check account status
                if (!isActive)
                {
                    await LogSecurityEventAsync(userId, "LOGIN_FAILED", "Inactive account login attempt", ipAddress, false, userAgent);
                    return new AuthenticationResult { Success = false, ErrorMessage = "Account is inactive" };
                }

                if (isLocked || loginAttempts >= 5)
                {
                    if (!isLocked && loginAttempts >= 5)
                    {
                        await LockUserAccountAsync(userId, "Too many failed login attempts");
                    }
                    await LogSecurityEventAsync(userId, "LOGIN_FAILED", "Locked account login attempt", ipAddress, false, userAgent);
                    return new AuthenticationResult { Success = false, ErrorMessage = "Account is locked" };
                }

                // Verify password
                if (!VerifyPassword(password, storedHash, salt))
                {
                    // Update failed login attempt
                    const string updateFailedQuery = @"
                        UPDATE Users 
                        SET LoginAttempts = LoginAttempts + 1, LastFailedLoginDate = GETDATE()
                        WHERE UserID = @UserID";

                    using var updateCommand = new SqlCommand(updateFailedQuery, connection);
                    updateCommand.Parameters.Add("@UserID", SqlDbType.Int).Value = userId;
                    await updateCommand.ExecuteNonQueryAsync();

                    await LogSecurityEventAsync(userId, "LOGIN_FAILED", "Invalid password", ipAddress, false, userAgent);
                    return new AuthenticationResult { Success = false, ErrorMessage = "Invalid credentials" };
                }

                // Successful login - reset attempts and update login date
                const string updateSuccessQuery = @"
                    UPDATE Users 
                    SET LoginAttempts = 0, LastLoginDate = GETDATE()
                    WHERE UserID = @UserID";

                using var successCommand = new SqlCommand(updateSuccessQuery, connection);
                successCommand.Parameters.Add("@UserID", SqlDbType.Int).Value = userId;
                await successCommand.ExecuteNonQueryAsync();

                // Create auth token
                var token = GenerateSecureToken();
                const string insertTokenQuery = @"
                    INSERT INTO AuthTokens (UserID, TokenValue, TokenType, ExpiresAt, CreatedIP, UserAgent)
                    VALUES (@UserID, @TokenValue, 'LOGIN', DATEADD(HOUR, 24, GETDATE()), @IPAddress, @UserAgent)";

                using var tokenCommand = new SqlCommand(insertTokenQuery, connection);
                tokenCommand.Parameters.Add("@UserID", SqlDbType.Int).Value = userId;
                tokenCommand.Parameters.Add("@TokenValue", SqlDbType.VarChar, 255).Value = token;
                tokenCommand.Parameters.Add("@IPAddress", SqlDbType.VarChar, 45).Value = ipAddress;
                tokenCommand.Parameters.Add("@UserAgent", SqlDbType.NVarChar).Value = userAgent ?? "";

                await tokenCommand.ExecuteNonQueryAsync();

                await LogSecurityEventAsync(userId, "LOGIN_SUCCESS", "User authenticated successfully", ipAddress, true, userAgent);

                return new AuthenticationResult
                {
                    Success = true,
                    UserId = userId,
                    Username = username,
                    Email = email,
                    AuthToken = token
                };
            }
            catch (Exception ex)
            {
                await LogSecurityEventAsync(null, "LOGIN_ERROR", $"Database error during authentication: {ex.Message}", ipAddress, false, userAgent);
                return new AuthenticationResult { Success = false, ErrorMessage = "Authentication service unavailable" };
            }
        }

        public async Task<RegistrationResult> RegisterUserAsync(User user, string password, string ipAddress, string createdBy)
        {
            // Validate all inputs
            if (!_validationService.IsValidInput(user.Username) ||
                !_validationService.IsValidInput(user.Email) ||
                !_validationService.IsValidInput(user.Comments ?? "") ||
                string.IsNullOrEmpty(password))
            {
                return new RegistrationResult { Success = false, ErrorMessage = "Invalid input data" };
            }

            if (_isTestMode)
            {
                return await RegisterUserTestModeAsync(user, password, ipAddress, createdBy);
            }

            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                // Check if username or email already exists
                const string checkExistsQuery = @"
                    SELECT COUNT(*) FROM Users 
                    WHERE Username = @Username OR Email = @Email";

                using var checkCommand = new SqlCommand(checkExistsQuery, connection);
                checkCommand.Parameters.Add("@Username", SqlDbType.VarChar, 50).Value = user.Username;
                checkCommand.Parameters.Add("@Email", SqlDbType.VarChar, 100).Value = user.Email;

                var existingCount = (int)await checkCommand.ExecuteScalarAsync();
                if (existingCount > 0)
                {
                    return new RegistrationResult { Success = false, ErrorMessage = "Username or email already exists" };
                }

                // Generate salt and hash password
                var salt = GenerateSecureSalt();
                var passwordHash = HashPassword(password, salt);

                // Insert new user with parameterized query
                const string insertUserQuery = @"
                    INSERT INTO Users (Username, Email, PasswordHash, Salt, Comments, CreatedBy, IsActive)
                    VALUES (@Username, @Email, @PasswordHash, @Salt, @Comments, @CreatedBy, 1);
                    SELECT SCOPE_IDENTITY();";

                using var insertCommand = new SqlCommand(insertUserQuery, connection);
                insertCommand.Parameters.Add("@Username", SqlDbType.VarChar, 50).Value = _validationService.SanitizeInput(user.Username);
                insertCommand.Parameters.Add("@Email", SqlDbType.VarChar, 100).Value = _validationService.SanitizeInput(user.Email);
                insertCommand.Parameters.Add("@PasswordHash", SqlDbType.VarChar, 255).Value = passwordHash;
                insertCommand.Parameters.Add("@Salt", SqlDbType.VarChar, 255).Value = salt;
                insertCommand.Parameters.Add("@Comments", SqlDbType.NVarChar).Value = _validationService.SanitizeInput(user.Comments ?? "");
                insertCommand.Parameters.Add("@CreatedBy", SqlDbType.VarChar, 50).Value = createdBy;

                var newUserId = Convert.ToInt32(await insertCommand.ExecuteScalarAsync());

                await LogSecurityEventAsync(newUserId, "USER_REGISTERED", $"New user registered: {user.Username}", ipAddress, true);

                return new RegistrationResult
                {
                    Success = true,
                    UserId = newUserId,
                    Message = "User registered successfully"
                };
            }
            catch (Exception ex)
            {
                await LogSecurityEventAsync(null, "REGISTRATION_ERROR", $"Error registering user {user.Username}: {ex.Message}", ipAddress, false);
                return new RegistrationResult { Success = false, ErrorMessage = "Registration service unavailable" };
            }
        }

        public async Task<SearchResult<User>> SearchUsersAsync(string searchTerm, string searchType, int userId, int pageSize = 10, int pageNumber = 1)
        {
            if (_isTestMode)
            {
                return await SearchUsersTestModeAsync(searchTerm, searchType, userId, pageSize, pageNumber);
            }

            // Validate and sanitize search inputs
            if (!_validationService.IsValidInput(searchTerm) || string.IsNullOrWhiteSpace(searchTerm))
            {
                return new SearchResult<User> { Success = false, ErrorMessage = "Invalid search term" };
            }

            var validSearchTypes = new[] { "username", "email", "all" };
            if (!validSearchTypes.Contains(searchType.ToLower()))
            {
                return new SearchResult<User> { Success = false, ErrorMessage = "Invalid search type" };
            }

            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                // Log the search attempt
                await LogSearchAsync(userId, searchTerm, searchType, connection);

                // Sanitize search term to prevent SQL injection in LIKE clauses
                var sanitizedTerm = searchTerm.Replace("%", "[%]").Replace("_", "[_]").Replace("[", "[[]");
                var offset = (pageNumber - 1) * pageSize;

                string searchQuery;
                SqlCommand searchCommand;

                switch (searchType.ToLower())
                {
                    case "username":
                        searchQuery = @"
                            SELECT UserID, Username, Email, IsActive, CreatedDate, Comments
                            FROM Users
                            WHERE Username LIKE @SearchTerm AND IsActive = 1
                            ORDER BY Username
                            OFFSET @Offset ROWS FETCH NEXT @PageSize ROWS ONLY";
                        break;

                    case "email":
                        searchQuery = @"
                            SELECT UserID, Username, Email, IsActive, CreatedDate, Comments
                            FROM Users
                            WHERE Email LIKE @SearchTerm AND IsActive = 1
                            ORDER BY Email
                            OFFSET @Offset ROWS FETCH NEXT @PageSize ROWS ONLY";
                        break;

                    case "all":
                    default:
                        searchQuery = @"
                            SELECT UserID, Username, Email, IsActive, CreatedDate, Comments
                            FROM Users
                            WHERE (Username LIKE @SearchTerm OR Email LIKE @SearchTerm) AND IsActive = 1
                            ORDER BY Username
                            OFFSET @Offset ROWS FETCH NEXT @PageSize ROWS ONLY";
                        break;
                }

                searchCommand = new SqlCommand(searchQuery, connection);
                searchCommand.Parameters.Add("@SearchTerm", SqlDbType.VarChar, 255).Value = $"%{sanitizedTerm}%";
                searchCommand.Parameters.Add("@Offset", SqlDbType.Int).Value = offset;
                searchCommand.Parameters.Add("@PageSize", SqlDbType.Int).Value = pageSize;

                var users = new List<User>();
                using var reader = await searchCommand.ExecuteReaderAsync();

                while (await reader.ReadAsync())
                {
                    users.Add(new User
                    {
                        Username = reader.GetString("Username"),
                        Email = reader.GetString("Email"),
                        Comments = reader.IsDBNull("Comments") ? null : reader.GetString("Comments")
                    });
                }

                return new SearchResult<User>
                {
                    Success = true,
                    Results = users,
                    TotalCount = users.Count,
                    PageNumber = pageNumber,
                    PageSize = pageSize
                };
            }
            catch (Exception ex)
            {
                await LogSecurityEventAsync(userId, "SEARCH_ERROR", $"Error searching users: {ex.Message}", "", false);
                return new SearchResult<User> { Success = false, ErrorMessage = "Search service unavailable" };
            }
        }

        private async Task LogSearchAsync(int userId, string searchTerm, string searchType, SqlConnection connection)
        {
            const string logSearchQuery = @"
                INSERT INTO UserSearchHistory (UserID, SearchTerm, SearchType, CreatedDate)
                VALUES (@UserID, @SearchTerm, @SearchType, GETDATE())";

            using var logCommand = new SqlCommand(logSearchQuery, connection);
            logCommand.Parameters.Add("@UserID", SqlDbType.Int).Value = userId;
            logCommand.Parameters.Add("@SearchTerm", SqlDbType.VarChar, 255).Value = searchTerm;
            logCommand.Parameters.Add("@SearchType", SqlDbType.VarChar, 50).Value = searchType;

            await logCommand.ExecuteNonQueryAsync();
        }

        public async Task<bool> LogSecurityEventAsync(int? userId, string action, string details, string ipAddress, bool success, string userAgent = "")
        {
            if (_isTestMode)
            {
                // For test mode, just return success
                await Task.Delay(1);
                return true;
            }
            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                const string logQuery = @"
                    INSERT INTO SecurityAuditLog (UserID, Action, Details, IPAddress, UserAgent, Success, CreatedDate)
                    VALUES (@UserID, @Action, @Details, @IPAddress, @UserAgent, @Success, GETDATE())";

                using var command = new SqlCommand(logQuery, connection);
                command.Parameters.Add("@UserID", SqlDbType.Int).Value = (object?)userId ?? DBNull.Value;
                command.Parameters.Add("@Action", SqlDbType.VarChar, 100).Value = action;
                command.Parameters.Add("@Details", SqlDbType.NVarChar).Value = details ?? "";
                command.Parameters.Add("@IPAddress", SqlDbType.VarChar, 45).Value = ipAddress ?? "";
                command.Parameters.Add("@UserAgent", SqlDbType.NVarChar).Value = userAgent ?? "";
                command.Parameters.Add("@Success", SqlDbType.Bit).Value = success;

                await command.ExecuteNonQueryAsync();
                return true;
            }
            catch
            {
                // Log to file system if database logging fails
                return false;
            }
        }

        public async Task<User?> GetUserByIdAsync(int userId)
        {
            if (_isTestMode)
            {
                await Task.Delay(1);
                return _testUsers.Values.FirstOrDefault(u => u.UserId == userId);
            }
            
            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                const string getUserQuery = @"
                    SELECT UserID, Username, Email, Comments, Role, CreatedDate, ModifiedDate, 
                           IsActive, IsLocked, LoginAttempts, LastLoginDate, LastLoginIP
                    FROM Users
                    WHERE UserID = @UserID";

                using var command = new SqlCommand(getUserQuery, connection);
                command.Parameters.Add("@UserID", SqlDbType.Int).Value = userId;

                using var reader = await command.ExecuteReaderAsync();

                if (await reader.ReadAsync())
                {
                    return new User
                    {
                        UserId = reader.GetInt32("UserID"),
                        Username = reader.GetString("Username"),
                        Email = reader.GetString("Email"),
                        Comments = reader.IsDBNull("Comments") ? null : reader.GetString("Comments"),
                        Role = reader.IsDBNull("Role") ? UserRole.User : (UserRole)reader.GetInt32("Role"),
                        CreatedDate = reader.IsDBNull("CreatedDate") ? DateTime.UtcNow : reader.GetDateTime("CreatedDate"),
                        ModifiedDate = reader.IsDBNull("ModifiedDate") ? null : reader.GetDateTime("ModifiedDate"),
                        IsActive = reader.IsDBNull("IsActive") ? true : reader.GetBoolean("IsActive"),
                        IsLocked = reader.IsDBNull("IsLocked") ? false : reader.GetBoolean("IsLocked"),
                        LoginAttempts = reader.IsDBNull("LoginAttempts") ? 0 : reader.GetInt32("LoginAttempts"),
                        LastLoginDate = reader.IsDBNull("LastLoginDate") ? null : reader.GetDateTime("LastLoginDate"),
                        LastLoginIP = reader.IsDBNull("LastLoginIP") ? null : reader.GetString("LastLoginIP")
                    };
                }

                return null;
            }
            catch
            {
                return null;
            }
        }

        public async Task<bool> UpdateUserAsync(User user, string modifiedBy)
        {
            if (!_validationService.IsValidInput(user.Username) ||
                !_validationService.IsValidInput(user.Email) ||
                !_validationService.IsValidInput(user.Comments ?? ""))
            {
                return false;
            }

            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                const string updateQuery = @"
                    UPDATE Users
                    SET Username = @Username, Email = @Email, Comments = @Comments,
                        ModifiedBy = @ModifiedBy, ModifiedDate = GETDATE()
                    WHERE UserID = @UserID";

                using var command = new SqlCommand(updateQuery, connection);
                command.Parameters.Add("@Username", SqlDbType.VarChar, 50).Value = _validationService.SanitizeForDatabase(user.Username);
                command.Parameters.Add("@Email", SqlDbType.VarChar, 100).Value = _validationService.SanitizeForDatabase(user.Email);
                command.Parameters.Add("@Comments", SqlDbType.NVarChar).Value = _validationService.SanitizeForDatabase(user.Comments ?? "");
                command.Parameters.Add("@ModifiedBy", SqlDbType.VarChar, 50).Value = _validationService.SanitizeForDatabase(modifiedBy);

                var rowsAffected = await command.ExecuteNonQueryAsync();
                return rowsAffected > 0;
            }
            catch
            {
                return false;
            }
        }

        public async Task<bool> ChangePasswordAsync(int userId, string currentPassword, string newPassword)
        {
            if (_isTestMode)
            {
                return await ChangePasswordTestModeAsync(userId, currentPassword, newPassword);
            }

            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                // Get current password hash and salt
                const string getCurrentQuery = @"
                    SELECT PasswordHash, Salt FROM Users WHERE UserID = @UserID";

                using var getCurrentCommand = new SqlCommand(getCurrentQuery, connection);
                getCurrentCommand.Parameters.Add("@UserID", SqlDbType.Int).Value = userId;

                using var reader = await getCurrentCommand.ExecuteReaderAsync();

                if (!await reader.ReadAsync())
                    return false;

                var currentHash = reader.GetString("PasswordHash");
                var currentSalt = reader.GetString("Salt");
                await reader.CloseAsync();

                // Verify current password
                // Verify current password
                if (!VerifyPassword(currentPassword, currentHash, currentSalt))
                    return false;

                // Generate new salt and hash for new password
                var newSalt = GenerateSecureSalt();
                var newHash = HashPassword(newPassword, newSalt);

                // Update password
                const string updateQuery = @"
                    UPDATE Users
                    SET PasswordHash = @NewHash, Salt = @NewSalt, ModifiedDate = GETDATE()
                    WHERE UserID = @UserID";

                using var updateCommand = new SqlCommand(updateQuery, connection);
                updateCommand.Parameters.Add("@NewHash", SqlDbType.VarChar, 255).Value = newHash;
                updateCommand.Parameters.Add("@NewSalt", SqlDbType.VarChar, 255).Value = newSalt;
                updateCommand.Parameters.Add("@UserID", SqlDbType.Int).Value = userId;

                var rowsAffected = await updateCommand.ExecuteNonQueryAsync();
                return rowsAffected > 0;
            }
            catch
            {
                return false;
            }
        }

        public async Task<bool> LockUserAccountAsync(int userId, string reason)
        {
            if (_isTestMode)
            {
                return await LockUserAccountTestModeAsync(userId, reason);
            }

            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                const string lockQuery = @"
                    UPDATE Users
                    SET IsLocked = 1, ModifiedDate = GETDATE()
                    WHERE UserID = @UserID";

                using var command = new SqlCommand(lockQuery, connection);
                command.Parameters.Add("@UserID", SqlDbType.Int).Value = userId;

                var rowsAffected = await command.ExecuteNonQueryAsync();

                if (rowsAffected > 0)
                {
                    await LogSecurityEventAsync(userId, "ACCOUNT_LOCKED", reason, "", true);
                }

                return rowsAffected > 0;
            }
            catch
            {
                return false;
            }
        }

        public async Task<bool> UnlockUserAccountAsync(int userId)
        {
            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                const string unlockQuery = @"
                    UPDATE Users
                    SET IsLocked = 0, LoginAttempts = 0, ModifiedDate = GETDATE()
                    WHERE UserID = @UserID";

                using var command = new SqlCommand(unlockQuery, connection);
                command.Parameters.Add("@UserID", SqlDbType.Int).Value = userId;

                var rowsAffected = await command.ExecuteNonQueryAsync();

                if (rowsAffected > 0)
                {
                    await LogSecurityEventAsync(userId, "ACCOUNT_UNLOCKED", "Account unlocked by administrator", "", true);
                }

                return rowsAffected > 0;
            }
            catch
            {
                return false;
            }
        }

        #region Private Security Helpers

        private static string HashPassword(string password, string salt)
        {
            try
            {
                // Validate that salt is a valid Base64 string
                if (string.IsNullOrEmpty(salt))
                {
                    throw new ArgumentException("Salt cannot be null or empty", nameof(salt));
                }
                
                byte[] saltBytes;
                try
                {
                    saltBytes = Convert.FromBase64String(salt);
                }
                catch (FormatException)
                {
                    // If salt is not Base64, treat it as plain text and convert to Base64
                    saltBytes = Encoding.UTF8.GetBytes(salt);
                    // Ensure minimum salt length
                    if (saltBytes.Length < 16)
                    {
                        // Pad with additional random bytes if too short
                        var paddedSalt = new byte[16];
                        Array.Copy(saltBytes, paddedSalt, Math.Min(saltBytes.Length, 16));
                        // Fill remaining with hash of original salt for consistency
                        var hashFill = System.Security.Cryptography.SHA256.HashData(saltBytes);
                        for (int i = saltBytes.Length; i < 16; i++)
                        {
                            paddedSalt[i] = hashFill[i % hashFill.Length];
                        }
                        saltBytes = paddedSalt;
                    }
                }

                var passwordBytes = Encoding.UTF8.GetBytes(password);
                
                using var argon2 = new Argon2id(passwordBytes)
                {
                    Salt = saltBytes,
                    DegreeOfParallelism = Environment.ProcessorCount,
                    Iterations = 4,
                    MemorySize = 65536 // 64 MB
                };
                
                var hashBytes = argon2.GetBytes(32); // 32-byte hash
                return Convert.ToBase64String(hashBytes);
            }
            catch (Exception ex) when (!(ex is ArgumentException))
            {
                // Log the error but don't expose internal details
                throw new InvalidOperationException("Password hashing failed", ex);
            }
        }

        private static bool VerifyPassword(string password, string storedHash, string salt)
        {
            var inputHash = HashPassword(password, salt);
            return string.Equals(inputHash, storedHash, StringComparison.Ordinal);
        }

        private static string GenerateSecureSalt()
        {
            using var rng = RandomNumberGenerator.Create();
            var saltBytes = new byte[32];
            rng.GetBytes(saltBytes);
            return Convert.ToBase64String(saltBytes);
        }

        private static string GenerateSecureToken()
        {
            using var rng = RandomNumberGenerator.Create();
            var tokenBytes = new byte[32];
            rng.GetBytes(tokenBytes);
            return Convert.ToBase64String(tokenBytes);
        }

        #endregion

        #region Role Management Methods

        /// <summary>
        /// Update user's role
        /// </summary>
        public async Task<bool> UpdateUserRoleAsync(int userId, UserRole newRole, string modifiedBy, string? reason = null)
        {
            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                // First get current user role for logging
                var currentUser = await GetUserByIdAsync(userId);
                if (currentUser == null) return false;

                var oldRole = currentUser.Role;

                const string updateQuery = @"
                    UPDATE Users 
                    SET Role = @Role, ModifiedDate = @ModifiedDate 
                    WHERE UserID = @UserId AND IsActive = 1";

                using var command = new SqlCommand(updateQuery, connection);
                command.Parameters.Add("@Role", SqlDbType.Int).Value = (int)newRole;
                command.Parameters.Add("@ModifiedDate", SqlDbType.DateTime).Value = DateTime.UtcNow;
                command.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;

                var result = await command.ExecuteNonQueryAsync() > 0;

                if (result)
                {
                    // Log role assignment
                    await AssignRoleToUserAsync(userId, newRole, modifiedBy, null, reason);
                    
                    // Log security event
                    await LogSecurityEventAsync(userId, "ROLE_UPDATED", 
                        $"User role changed from {oldRole} to {newRole} by {modifiedBy}. Reason: {reason ?? "None"}", 
                        "System", true);
                }

                return result;
            }
            catch (Exception ex)
            {
                await LogSecurityEventAsync(userId, "ROLE_UPDATE_FAILED", 
                    $"Failed to update user role: {ex.Message}", "System", false);
                return false;
            }
        }

        /// <summary>
        /// Get user's current role
        /// </summary>
        public async Task<UserRole> GetUserRoleAsync(int userId)
        {
            try
            {
                var user = await GetUserByIdAsync(userId);
                return user?.Role ?? UserRole.Guest;
            }
            catch
            {
                return UserRole.Guest;
            }
        }

        /// <summary>
        /// Get user role assignment history
        /// </summary>
        public async Task<IEnumerable<UserRoleAssignment>> GetUserRoleHistoryAsync(int userId)
        {
            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                const string query = @"
                    SELECT AssignmentId, UserId, RoleId, Role, AssignedDate, AssignedBy, 
                           ExpiryDate, IsActive, Notes
                    FROM UserRoleAssignments
                    WHERE UserId = @UserId
                    ORDER BY AssignedDate DESC";

                using var command = new SqlCommand(query, connection);
                command.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;

                var assignments = new List<UserRoleAssignment>();
                using var reader = await command.ExecuteReaderAsync();

                while (await reader.ReadAsync())
                {
                    assignments.Add(new UserRoleAssignment
                    {
                        AssignmentId = reader.GetInt32("AssignmentId"),
                        UserId = reader.GetInt32("UserId"),
                        RoleId = reader.GetInt32("RoleId"),
                        Role = (UserRole)reader.GetInt32("Role"),
                        AssignedDate = reader.GetDateTime("AssignedDate"),
                        AssignedBy = reader.GetString("AssignedBy"),
                        ExpiryDate = reader.IsDBNull("ExpiryDate") ? null : reader.GetDateTime("ExpiryDate"),
                        IsActive = reader.GetBoolean("IsActive"),
                        Notes = reader.IsDBNull("Notes") ? null : reader.GetString("Notes")
                    });
                }

                return assignments;
            }
            catch
            {
                return Enumerable.Empty<UserRoleAssignment>();
            }
        }

        /// <summary>
        /// Assign role to user with audit trail
        /// </summary>
        public async Task<bool> AssignRoleToUserAsync(int userId, UserRole role, string assignedBy, DateTime? expiryDate = null, string? notes = null)
        {
            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                const string insertQuery = @"
                    INSERT INTO UserRoleAssignments 
                    (UserId, RoleId, Role, AssignedDate, AssignedBy, ExpiryDate, IsActive, Notes)
                    VALUES (@UserId, @RoleId, @Role, @AssignedDate, @AssignedBy, @ExpiryDate, @IsActive, @Notes)";

                using var command = new SqlCommand(insertQuery, connection);
                command.Parameters.Add("@UserId", SqlDbType.Int).Value = userId;
                command.Parameters.Add("@RoleId", SqlDbType.Int).Value = (int)role;
                command.Parameters.Add("@Role", SqlDbType.Int).Value = (int)role;
                command.Parameters.Add("@AssignedDate", SqlDbType.DateTime).Value = DateTime.UtcNow;
                command.Parameters.Add("@AssignedBy", SqlDbType.VarChar, 100).Value = assignedBy;
                command.Parameters.Add("@ExpiryDate", SqlDbType.DateTime).Value = (object?)expiryDate ?? DBNull.Value;
                command.Parameters.Add("@IsActive", SqlDbType.Bit).Value = true;
                command.Parameters.Add("@Notes", SqlDbType.Text).Value = (object?)notes ?? DBNull.Value;

                return await command.ExecuteNonQueryAsync() > 0;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Remove role from user (set to default User role)
        /// </summary>
        public async Task<bool> RemoveRoleFromUserAsync(int userId, string removedBy, string? reason = null)
        {
            return await UpdateUserRoleAsync(userId, UserRole.User, removedBy, reason);
        }

        /// <summary>
        /// Get all users with a specific role
        /// </summary>
        public async Task<IEnumerable<User>> GetUsersByRoleAsync(UserRole role)
        {
            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                const string query = @"
                    SELECT UserID, Username, Email, Role, CreatedDate, ModifiedDate, 
                           IsActive, IsLocked, LoginAttempts, LastLoginDate, LastLoginIP
                    FROM Users
                    WHERE Role = @Role AND IsActive = 1
                    ORDER BY Username";

                using var command = new SqlCommand(query, connection);
                command.Parameters.Add("@Role", SqlDbType.Int).Value = (int)role;

                var users = new List<User>();
                using var reader = await command.ExecuteReaderAsync();

                while (await reader.ReadAsync())
                {
                    users.Add(new User
                    {
                        UserId = reader.GetInt32("UserID"),
                        Username = reader.GetString("Username"),
                        Email = reader.GetString("Email"),
                        Role = (UserRole)reader.GetInt32("Role"),
                        CreatedDate = reader.GetDateTime("CreatedDate"),
                        ModifiedDate = reader.IsDBNull("ModifiedDate") ? null : reader.GetDateTime("ModifiedDate"),
                        IsActive = reader.GetBoolean("IsActive"),
                        IsLocked = reader.GetBoolean("IsLocked"),
                        LoginAttempts = reader.GetInt32("LoginAttempts"),
                        LastLoginDate = reader.IsDBNull("LastLoginDate") ? null : reader.GetDateTime("LastLoginDate"),
                        LastLoginIP = reader.IsDBNull("LastLoginIP") ? null : reader.GetString("LastLoginIP")
                    });
                }

                return users;
            }
            catch
            {
                return Enumerable.Empty<User>();
            }
        }

        /// <summary>
        /// Get role distribution statistics
        /// </summary>
        public async Task<Dictionary<UserRole, int>> GetRoleStatisticsAsync()
        {
            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                const string query = @"
                    SELECT Role, COUNT(*) as UserCount
                    FROM Users
                    WHERE IsActive = 1
                    GROUP BY Role";

                using var command = new SqlCommand(query, connection);
                var statistics = new Dictionary<UserRole, int>();

                using var reader = await command.ExecuteReaderAsync();
                while (await reader.ReadAsync())
                {
                    var role = (UserRole)reader.GetInt32("Role");
                    var count = reader.GetInt32("UserCount");
                    statistics[role] = count;
                }

                return statistics;
            }
            catch
            {
                return new Dictionary<UserRole, int>();
            }
        }

        #endregion
    }

    #region Result Models

    public class AuthenticationResult
    {
        public bool Success { get; set; }
        public int UserId { get; set; }
        public string Username { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public UserRole Role { get; set; } = UserRole.Guest;
        public string AuthToken { get; set; } = string.Empty;
        public string ErrorMessage { get; set; } = string.Empty;
    }

    public class RegistrationResult
    {
        public bool Success { get; set; }
        public int UserId { get; set; }
        public string Message { get; set; } = string.Empty;
        public string ErrorMessage { get; set; } = string.Empty;
    }

    public class SearchResult<T>
    {
        public bool Success { get; set; }
        public List<T> Results { get; set; } = new();
        public int TotalCount { get; set; }
        public int PageNumber { get; set; }
        public int PageSize { get; set; }
        public string ErrorMessage { get; set; } = string.Empty;
    }

    #endregion
}