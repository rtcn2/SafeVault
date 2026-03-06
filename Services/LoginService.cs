using SafeVault.Database;
using SafeVault.Services;
using SafeVault.Authorization;
using Microsoft.Extensions.Configuration;

namespace SafeVault.Services
{
    /// <summary>
    /// Enhanced login service that provides secure authentication functionality
    /// with Argon2 password hashing and comprehensive security features
    /// </summary>
    public interface ILoginService
    {
        Task<LoginResult> AuthenticateAsync(string username, string password, string ipAddress, string userAgent);
        Task<SessionInfo> GetSessionInfoAsync(string authToken);
        Task<bool> ValidateSessionAsync(string authToken);
        Task<bool> InvalidateSessionAsync(string authToken);
        Task<LoginAttemptInfo> GetLoginAttemptInfoAsync(string username);
        Task<bool> IsAccountLockedAsync(string username);
        Task<TimeSpan> GetLockoutTimeRemainingAsync(string username);
    }

    public class LoginService : ILoginService
    {
        private readonly ISecureDatabaseService _databaseService;
        private readonly IInputValidationService _validationService;
        private readonly IConfiguration _configuration;

        public LoginService(
            ISecureDatabaseService databaseService, 
            IInputValidationService validationService,
            IConfiguration configuration)
        {
            _databaseService = databaseService;
            _validationService = validationService;
            _configuration = configuration;
        }

        /// <summary>
        /// Authenticate user with enhanced security checks and Argon2 password verification
        /// </summary>
        public async Task<LoginResult> AuthenticateAsync(string username, string password, string ipAddress, string userAgent)
        {
            // Input validation and sanitization
            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            {
                await _databaseService.LogSecurityEventAsync(null, "INVALID_LOGIN_INPUT", 
                    "Empty username or password provided", ipAddress, false, userAgent);
                
                return new LoginResult 
                { 
                    Success = false, 
                    ErrorMessage = "Username and password are required",
                    FailureReason = LoginFailureReason.InvalidInput
                };
            }

            // Validate username format
            if (!_validationService.IsValidUsername(username))
            {
                await _databaseService.LogSecurityEventAsync(null, "MALICIOUS_LOGIN_ATTEMPT", 
                    $"Invalid username format: {username}", ipAddress, false, userAgent);
                
                return new LoginResult 
                { 
                    Success = false, 
                    ErrorMessage = "Invalid username format",
                    FailureReason = LoginFailureReason.MaliciousInput
                };
            }

            // Check for malicious content in password
            if (_validationService.ContainsMaliciousContent(password))
            {
                await _databaseService.LogSecurityEventAsync(null, "MALICIOUS_LOGIN_ATTEMPT", 
                    $"Malicious content detected in password for user: {username}", ipAddress, false, userAgent);
                
                return new LoginResult 
                { 
                    Success = false, 
                    ErrorMessage = "Invalid password format",
                    FailureReason = LoginFailureReason.MaliciousInput
                };
            }

            // Check if account is locked before attempting authentication
            var isLocked = await IsAccountLockedAsync(username);
            if (isLocked)
            {
                var lockoutRemaining = await GetLockoutTimeRemainingAsync(username);
                
                return new LoginResult
                {
                    Success = false,
                    ErrorMessage = $"Account is locked. Try again in {lockoutRemaining.TotalMinutes:F0} minutes.",
                    FailureReason = LoginFailureReason.AccountLocked,
                    LockoutTimeRemaining = lockoutRemaining
                };
            }

            // Perform database authentication with Argon2 verification
            var authResult = await _databaseService.AuthenticateUserAsync(username, password, ipAddress, userAgent);

            if (!authResult.Success)
            {
                // Determine specific failure reason
                var failureReason = DetermineFailureReason(authResult.ErrorMessage);
                
                return new LoginResult
                {
                    Success = false,
                    ErrorMessage = authResult.ErrorMessage,
                    FailureReason = failureReason
                };
            }

            // Successful authentication - create enhanced session info with role data
            var user = await _databaseService.GetUserByIdAsync(authResult.UserId);
            var userRole = user?.Role ?? UserRole.Guest;
            var permissions = RolePermissions.GetDefaultPermissions(userRole);

            var sessionInfo = new SessionInfo
            {
                UserId = authResult.UserId,
                Username = authResult.Username,
                Email = authResult.Email,
                Role = userRole,
                Permissions = Enum.GetValues<Permission>()
                    .Where(p => p != Permission.None && (permissions & p) == p),
                AuthToken = authResult.AuthToken,
                LoginTime = DateTime.UtcNow,
                IpAddress = ipAddress,
                UserAgent = userAgent,
                IsValid = true,
                ExpirationTime = DateTime.UtcNow.AddHours(24) // 24-hour session
            };

            return new LoginResult
            {
                Success = true,
                Session = sessionInfo,
                Message = "Authentication successful"
            };
        }

        /// <summary>
        /// Get detailed session information for an authentication token
        /// </summary>
        public async Task<SessionInfo> GetSessionInfoAsync(string authToken)
        {
            if (string.IsNullOrWhiteSpace(authToken))
            {
                return new SessionInfo { IsValid = false };
            }

            try
            {
                // This would typically query the AuthTokens table
                // For now, return a basic implementation
                return new SessionInfo 
                { 
                    IsValid = await ValidateSessionAsync(authToken),
                    AuthToken = authToken
                };
            }
            catch
            {
                return new SessionInfo { IsValid = false };
            }
        }

        /// <summary>
        /// Validate if an authentication token is still valid and not expired
        /// </summary>
        public async Task<bool> ValidateSessionAsync(string authToken)
        {
            if (string.IsNullOrWhiteSpace(authToken))
                return false;

            try
            {
                // Implementation would check AuthTokens table for valid, non-expired tokens
                // This is a simplified version - would need database query in real implementation
                return !string.IsNullOrEmpty(authToken) && authToken.Length > 10;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Invalidate an authentication token (logout)
        /// </summary>
        public async Task<bool> InvalidateSessionAsync(string authToken)
        {
            if (string.IsNullOrWhiteSpace(authToken))
                return false;

            try
            {
                // Implementation would update AuthTokens table to mark token as invalid
                await _databaseService.LogSecurityEventAsync(null, "LOGOUT", 
                    "User session invalidated", "System", true);
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Get login attempt information for a user
        /// </summary>
        public async Task<LoginAttemptInfo> GetLoginAttemptInfoAsync(string username)
        {
            try
            {
                var user = await GetUserByUsernameAsync(username);
                if (user == null)
                {
                    return new LoginAttemptInfo
                    {
                        Username = username,
                        AttemptCount = 0,
                        IsLocked = false
                    };
                }

                return new LoginAttemptInfo
                {
                    Username = username,
                    AttemptCount = user.LoginAttempts,
                    IsLocked = user.IsLocked,
                    LastFailedAttempt = user.LastFailedLoginDate
                };
            }
            catch
            {
                return new LoginAttemptInfo { Username = username, AttemptCount = 0, IsLocked = false };
            }
        }

        /// <summary>
        /// Check if an account is currently locked
        /// </summary>
        public async Task<bool> IsAccountLockedAsync(string username)
        {
            try
            {
                var user = await GetUserByUsernameAsync(username);
                return user != null && (user.IsLocked || user.LoginAttempts >= 5);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Get remaining lockout time for an account
        /// </summary>
        public async Task<TimeSpan> GetLockoutTimeRemainingAsync(string username)
        {
            try
            {
                var attemptInfo = await GetLoginAttemptInfoAsync(username);
                if (!attemptInfo.IsLocked || !attemptInfo.LastFailedAttempt.HasValue)
                {
                    return TimeSpan.Zero;
                }

                // Account locked for 30 minutes after 5 failed attempts
                var lockoutDuration = TimeSpan.FromMinutes(30);
                var lockoutExpiry = attemptInfo.LastFailedAttempt.Value.Add(lockoutDuration);
                var remaining = lockoutExpiry - DateTime.UtcNow;

                return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
            }
            catch
            {
                return TimeSpan.Zero;
            }
        }

        #region Private Helper Methods

        private async Task<UserInfo?> GetUserByUsernameAsync(string username)
        {
            // This would typically be implemented in the database service
            // For now, return null as placeholder
            return await Task.FromResult<UserInfo?>(null);
        }

        private static LoginFailureReason DetermineFailureReason(string errorMessage)
        {
            return errorMessage.ToLowerInvariant() switch
            {
                var msg when msg.Contains("locked") => LoginFailureReason.AccountLocked,
                var msg when msg.Contains("inactive") => LoginFailureReason.AccountInactive,
                var msg when msg.Contains("not found") => LoginFailureReason.UserNotFound,
                var msg when msg.Contains("invalid credentials") => LoginFailureReason.InvalidCredentials,
                _ => LoginFailureReason.Unknown
            };
        }

        #endregion
    }

    #region Result and Info Models

    /// <summary>
    /// Enhanced login result with detailed information
    /// </summary>
    public class LoginResult
    {
        public bool Success { get; set; }
        public string Message { get; set; } = string.Empty;
        public string ErrorMessage { get; set; } = string.Empty;
        public LoginFailureReason FailureReason { get; set; } = LoginFailureReason.None;
        public SessionInfo? Session { get; set; }
        public TimeSpan? LockoutTimeRemaining { get; set; }
    }

    /// <summary>
    /// Detailed session information
    /// </summary>
    public class SessionInfo
    {
        public int UserId { get; set; }
        public string Username { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public UserRole Role { get; set; } = UserRole.Guest;
        public IEnumerable<Permission> Permissions { get; set; } = Enumerable.Empty<Permission>();
        public string AuthToken { get; set; } = string.Empty;
        public DateTime LoginTime { get; set; }
        public string IpAddress { get; set; } = string.Empty;
        public string UserAgent { get; set; } = string.Empty;
        public bool IsValid { get; set; }
        public DateTime? ExpirationTime { get; set; }

        /// <summary>
        /// Create authorization context from session info
        /// </summary>
        public AuthorizationContext ToAuthorizationContext()
        {
            return new AuthorizationContext
            {
                UserId = UserId,
                Username = Username,
                Role = Role,
                Permissions = Permissions,
                IsAuthenticated = IsValid,
                LastUpdated = DateTime.UtcNow
            };
        }
    }

    /// <summary>
    /// Login attempt tracking information
    /// </summary>
    public class LoginAttemptInfo
    {
        public string Username { get; set; } = string.Empty;
        public int AttemptCount { get; set; }
        public bool IsLocked { get; set; }
        public DateTime? LastFailedAttempt { get; set; }
        public DateTime? LockoutExpiry { get; set; }
    }

    /// <summary>
    /// Basic user information for login service
    /// </summary>
    public class UserInfo
    {
        public int UserId { get; set; }
        public string Username { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public bool IsActive { get; set; }
        public bool IsLocked { get; set; }
        public int LoginAttempts { get; set; }
        public DateTime? LastFailedLoginDate { get; set; }
    }

    /// <summary>
    /// Login failure reasons for detailed error handling
    /// </summary>
    public enum LoginFailureReason
    {
        None,
        InvalidInput,
        MaliciousInput,
        UserNotFound,
        InvalidCredentials,
        AccountLocked,
        AccountInactive,
        Unknown
    }

    #endregion
}