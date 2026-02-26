using System.Data;
using System.Data.SqlClient;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using SafeVault.Models;
using SafeVault.Services;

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
    }

    public class SecureDatabaseService : ISecureDatabaseService
    {
        private readonly string _connectionString;
        private readonly IInputValidationService _validationService;
        private readonly IConfiguration _configuration;

        public SecureDatabaseService(IConfiguration configuration, IInputValidationService validationService)
        {
            _configuration = configuration;
            _validationService = validationService;
            _connectionString = configuration.GetConnectionString("DefaultConnection") ?? 
                               "Server=(localdb)\\MSSQLLocalDB;Database=SafeVaultDB;Trusted_Connection=true;MultipleActiveResultSets=true";
        }

        public async Task<AuthenticationResult> AuthenticateUserAsync(string username, string password, string ipAddress, string userAgent)
        {
            // Validate inputs first
            if (!_validationService.IsValidUsername(username) || string.IsNullOrEmpty(password))
            {
                await LogSecurityEventAsync(null, "INVALID_LOGIN_ATTEMPT", $"Invalid credentials format for {username}", ipAddress, false, userAgent);
                return new AuthenticationResult { Success = false, ErrorMessage = "Invalid credentials" };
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
                var inputHash = HashPassword(password, salt);
                if (!VerifyPassword(inputHash, storedHash))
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
            try
            {
                using var connection = new SqlConnection(_connectionString);
                await connection.OpenAsync();

                const string getUserQuery = @"
                    SELECT Username, Email, Comments, IsActive, CreatedDate, LastLoginDate
                    FROM Users
                    WHERE UserID = @UserID AND IsActive = 1";

                using var command = new SqlCommand(getUserQuery, connection);
                command.Parameters.Add("@UserID", SqlDbType.Int).Value = userId;

                using var reader = await command.ExecuteReaderAsync();

                if (await reader.ReadAsync())
                {
                    return new User
                    {
                        Username = reader.GetString("Username"),
                        Email = reader.GetString("Email"),
                        Comments = reader.IsDBNull("Comments") ? null : reader.GetString("Comments")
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
                command.Parameters.Add("@Username", SqlDbType.VarChar, 50).Value = _validationService.SanitizeInput(user.Username);
                command.Parameters.Add("@Email", SqlDbType.VarChar, 100).Value = _validationService.SanitizeInput(user.Email);
                command.Parameters.Add("@Comments", SqlDbType.NVarChar).Value = _validationService.SanitizeInput(user.Comments ?? "");
                command.Parameters.Add("@ModifiedBy", SqlDbType.VarChar, 50).Value = modifiedBy;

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
                var inputHash = HashPassword(currentPassword, currentSalt);
                if (!VerifyPassword(inputHash, currentHash))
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
            using var sha256 = SHA256.Create();
            var combined = Encoding.UTF8.GetBytes(password + salt);
            var hashBytes = sha256.ComputeHash(combined);
            return Convert.ToBase64String(hashBytes);
        }

        private static bool VerifyPassword(string inputHash, string storedHash)
        {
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
    }

    #region Result Models

    public class AuthenticationResult
    {
        public bool Success { get; set; }
        public int UserId { get; set; }
        public string Username { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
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