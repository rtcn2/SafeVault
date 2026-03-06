using Microsoft.JSInterop;
using SafeVault.Authorization;
using System.Text.Json;

namespace SafeVault.Services
{
    /// <summary>
    /// Service for managing user sessions in Blazor WebAssembly
    /// Handles authentication state and role information
    /// </summary>
    public interface ISessionService
    {
        Task<bool> IsAuthenticatedAsync();
        Task<int> GetCurrentUserIdAsync();
        Task<AuthorizationContext> GetAuthorizationContextAsync();
        Task SetAuthorizationContextAsync(AuthorizationContext context);
        Task ClearSessionAsync();
        Task<string?> GetSessionTokenAsync();
        Task SetSessionTokenAsync(string token);
        Task<UserRole> GetCurrentUserRoleAsync();
        Task<bool> HasPermissionAsync(Permission permission);
        Task<bool> IsInRoleAsync(UserRole role);
        event Action? OnAuthenticationStateChanged;
    }

    public class SessionService : ISessionService
    {
        private readonly IJSRuntime _jsRuntime;
        private AuthorizationContext? _currentContext;

        public event Action? OnAuthenticationStateChanged;

        public SessionService(IJSRuntime jsRuntime)
        {
            _jsRuntime = jsRuntime;
        }

        /// <summary>
        /// Check if user is currently authenticated
        /// </summary>
        public async Task<bool> IsAuthenticatedAsync()
        {
            var context = await GetAuthorizationContextAsync();
            return context.IsAuthenticated && context.UserId > 0;
        }

        /// <summary>
        /// Get current user ID from session
        /// </summary>
        public async Task<int> GetCurrentUserIdAsync()
        {
            try
            {
                var userIdStr = await _jsRuntime.InvokeAsync<string>("localStorage.getItem", "currentUserId");
                if (int.TryParse(userIdStr, out var userId))
                {
                    return userId;
                }
            }
            catch
            {
                // Handle JS interop errors
            }
            
            return 0;
        }

        /// <summary>
        /// Get current authorization context
        /// </summary>
        public async Task<AuthorizationContext> GetAuthorizationContextAsync()
        {
            if (_currentContext != null && 
                DateTime.UtcNow.Subtract(_currentContext.LastUpdated).TotalMinutes < 5)
            {
                return _currentContext;
            }

            try
            {
                var contextJson = await _jsRuntime.InvokeAsync<string>("localStorage.getItem", "authContext");
                
                if (!string.IsNullOrEmpty(contextJson))
                {
                    _currentContext = JsonSerializer.Deserialize<AuthorizationContext>(contextJson);
                    
                    if (_currentContext != null)
                    {
                        return _currentContext;
                    }
                }
            }
            catch
            {
                // Handle deserialization errors
            }

            // Return default guest context
            _currentContext = new AuthorizationContext
            {
                UserId = 0,
                Username = "Guest",
                Role = UserRole.Guest,
                Permissions = RolePermissions.GetDefaultPermissions(UserRole.Guest)
                    .ToString().Split(',').Select(Enum.Parse<Permission>),
                IsAuthenticated = false,
                LastUpdated = DateTime.UtcNow
            };

            return _currentContext;
        }

        /// <summary>
        /// Set authorization context and persist to storage
        /// </summary>
        public async Task SetAuthorizationContextAsync(AuthorizationContext context)
        {
            try
            {
                context.LastUpdated = DateTime.UtcNow;
                _currentContext = context;

                var contextJson = JsonSerializer.Serialize(context);
                await _jsRuntime.InvokeVoidAsync("localStorage.setItem", "authContext", contextJson);
                await _jsRuntime.InvokeVoidAsync("localStorage.setItem", "currentUserId", context.UserId.ToString());

                OnAuthenticationStateChanged?.Invoke();
            }
            catch
            {
                // Handle JS interop errors
            }
        }

        /// <summary>
        /// Clear session and logout user
        /// </summary>
        public async Task ClearSessionAsync()
        {
            try
            {
                await _jsRuntime.InvokeVoidAsync("localStorage.removeItem", "authContext");
                await _jsRuntime.InvokeVoidAsync("localStorage.removeItem", "currentUserId");
                await _jsRuntime.InvokeVoidAsync("localStorage.removeItem", "sessionToken");

                _currentContext = new AuthorizationContext
                {
                    UserId = 0,
                    Username = "Guest",
                    Role = UserRole.Guest,
                    Permissions = Enumerable.Empty<Permission>(),
                    IsAuthenticated = false,
                    LastUpdated = DateTime.UtcNow
                };

                OnAuthenticationStateChanged?.Invoke();
            }
            catch
            {
                // Handle JS interop errors
            }
        }

        /// <summary>
        /// Get current session token
        /// </summary>
        public async Task<string?> GetSessionTokenAsync()
        {
            try
            {
                return await _jsRuntime.InvokeAsync<string>("localStorage.getItem", "sessionToken");
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Set session token
        /// </summary>
        public async Task SetSessionTokenAsync(string token)
        {
            try
            {
                await _jsRuntime.InvokeVoidAsync("localStorage.setItem", "sessionToken", token);
            }
            catch
            {
                // Handle JS interop errors
            }
        }

        /// <summary>
        /// Get current user's role
        /// </summary>
        public async Task<UserRole> GetCurrentUserRoleAsync()
        {
            var context = await GetAuthorizationContextAsync();
            return context.Role;
        }

        /// <summary>
        /// Check if current user has specific permission
        /// </summary>
        public async Task<bool> HasPermissionAsync(Permission permission)
        {
            var context = await GetAuthorizationContextAsync();
            return context.HasPermission(permission);
        }

        /// <summary>
        /// Check if current user is in specific role
        /// </summary>
        public async Task<bool> IsInRoleAsync(UserRole role)
        {
            var context = await GetAuthorizationContextAsync();
            return context.IsInRole(role);
        }
    }
}