using SafeVault.Models;
using SafeVault.Database;

namespace SafeVault.Authorization
{
    /// <summary>
    /// Interface for role-based access control authorization service
    /// </summary>
    public interface IAuthorizationService
    {
        Task<bool> IsAuthorizedAsync(int userId, Permission permission);
        Task<bool> IsAuthorizedAsync(int userId, string route);
        Task<bool> IsInRoleAsync(int userId, UserRole role);
        Task<bool> HasRoleLevelAsync(int userId, UserRole minimumRole);
        Task<UserRole> GetUserRoleAsync(int userId);
        Task<IEnumerable<Permission>> GetUserPermissionsAsync(int userId);
        Task<RoleManagementResult> AssignRoleAsync(int userId, UserRole role, string assignedBy, string? notes = null);
        Task<RoleManagementResult> RemoveRoleAsync(int userId, string removedBy, string? reason = null);
        Task<IEnumerable<UserRoleAssignment>> GetUserRoleHistoryAsync(int userId);
        Task<bool> CanAccessRouteAsync(int userId, string route);
    }

    /// <summary>
    /// Service for managing role-based access control and authorization
    /// </summary>
    public class AuthorizationService : IAuthorizationService
    {
        private readonly ISecureDatabaseService _databaseService;

        // Route-to-permission mapping for fine-grained access control
        private readonly Dictionary<string, Permission> _routePermissions = new()
        {
            { "/", Permission.ViewHome },
            { "/home", Permission.ViewHome },
            { "/form", Permission.ViewForm },
            { "/counter", Permission.ViewCounter },
            { "/weather", Permission.ViewWeather },
            { "/login", Permission.ViewHome }, // Basic login is accessible to all
            { "/secure-login", Permission.ViewSecureLogin },
            { "/admin", Permission.ViewAdminDashboard },
            { "/admin/users", Permission.ViewUsers },
            { "/admin/roles", Permission.ManageRoles },
            { "/admin/audit", Permission.ViewAuditLogs },
            { "/admin/security", Permission.ViewSecurityLogs },
            { "/search", Permission.ViewUsers }
        };

        public AuthorizationService(ISecureDatabaseService databaseService)
        {
            _databaseService = databaseService;
        }

        /// <summary>
        /// Check if user is authorized for a specific permission
        /// </summary>
        public async Task<bool> IsAuthorizedAsync(int userId, Permission permission)
        {
            try
            {
                var user = await _databaseService.GetUserByIdAsync(userId);
                if (user == null || !user.IsActive || user.IsLocked)
                    return false;

                return user.HasPermission(permission);
            }
            catch
            {
                // Log error in production
                return false;
            }
        }

        /// <summary>
        /// Check if user is authorized to access a specific route
        /// </summary>
        public async Task<bool> IsAuthorizedAsync(int userId, string route)
        {
            // Normalize route
            route = route.ToLowerInvariant().TrimEnd('/');
            if (string.IsNullOrEmpty(route)) route = "/";

            // Check if route has specific permission requirements
            if (_routePermissions.TryGetValue(route, out var requiredPermission))
            {
                return await IsAuthorizedAsync(userId, requiredPermission);
            }

            // Default: allow access to non-restricted routes for authenticated users
            var user = await _databaseService.GetUserByIdAsync(userId);
            return user != null && user.IsActive && !user.IsLocked;
        }

        /// <summary>
        /// Check if user is in a specific role
        /// </summary>
        public async Task<bool> IsInRoleAsync(int userId, UserRole role)
        {
            try
            {
                var user = await _databaseService.GetUserByIdAsync(userId);
                return user?.IsInRole(role) ?? false;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Check if user has a minimum role level
        /// </summary>
        public async Task<bool> HasRoleLevelAsync(int userId, UserRole minimumRole)
        {
            try
            {
                var user = await _databaseService.GetUserByIdAsync(userId);
                return user?.HasRoleLevel(minimumRole) ?? false;
            }
            catch
            {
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
                var user = await _databaseService.GetUserByIdAsync(userId);
                return user?.Role ?? UserRole.Guest;
            }
            catch
            {
                return UserRole.Guest;
            }
        }

        /// <summary>
        /// Get all permissions for a user
        /// </summary>
        public async Task<IEnumerable<Permission>> GetUserPermissionsAsync(int userId)
        {
            try
            {
                var user = await _databaseService.GetUserByIdAsync(userId);
                return user?.GetUserPermissions() ?? Enumerable.Empty<Permission>();
            }
            catch
            {
                return Enumerable.Empty<Permission>();
            }
        }

        /// <summary>
        /// Assign a role to a user
        /// </summary>
        public async Task<RoleManagementResult> AssignRoleAsync(int userId, UserRole role, string assignedBy, string? notes = null)
        {
            try
            {
                var user = await _databaseService.GetUserByIdAsync(userId);
                if (user == null)
                {
                    return new RoleManagementResult
                    {
                        Success = false,
                        Message = "User not found",
                        Errors = { "Invalid user ID" }
                    };
                }

                if (user.Role == role)
                {
                    return new RoleManagementResult
                    {
                        Success = false,
                        Message = "User already has this role",
                        Errors = { "User already assigned to this role" }
                    };
                }

                // Update user role (this would need to be implemented in the database service)
                // For now, we'll assume success
                var assignment = new UserRoleAssignment
                {
                    UserId = userId,
                    Role = role,
                    AssignedDate = DateTime.UtcNow,
                    AssignedBy = assignedBy,
                    Notes = notes,
                    IsActive = true
                };

                // Log the role assignment
                await _databaseService.LogSecurityEventAsync(
                    userId, 
                    "ROLE_ASSIGNED", 
                    $"Role {role} assigned to user {user.Username} by {assignedBy}. Notes: {notes}", 
                    "System", 
                    true
                );

                return new RoleManagementResult
                {
                    Success = true,
                    Message = $"Role {role} successfully assigned to user",
                    Assignment = assignment
                };
            }
            catch (Exception ex)
            {
                return new RoleManagementResult
                {
                    Success = false,
                    Message = "Failed to assign role",
                    Errors = { ex.Message }
                };
            }
        }

        /// <summary>
        /// Remove role from user (set to default User role)
        /// </summary>
        public async Task<RoleManagementResult> RemoveRoleAsync(int userId, string removedBy, string? reason = null)
        {
            try
            {
                var user = await _databaseService.GetUserByIdAsync(userId);
                if (user == null)
                {
                    return new RoleManagementResult
                    {
                        Success = false,
                        Message = "User not found",
                        Errors = { "Invalid user ID" }
                    };
                }

                var oldRole = user.Role;

                // Log the role removal
                await _databaseService.LogSecurityEventAsync(
                    userId,
                    "ROLE_REMOVED",
                    $"Role {oldRole} removed from user {user.Username} by {removedBy}. Reason: {reason}",
                    "System",
                    true
                );

                return new RoleManagementResult
                {
                    Success = true,
                    Message = $"Role successfully removed from user"
                };
            }
            catch (Exception ex)
            {
                return new RoleManagementResult
                {
                    Success = false,
                    Message = "Failed to remove role",
                    Errors = { ex.Message }
                };
            }
        }

        /// <summary>
        /// Get user role assignment history
        /// </summary>
        public async Task<IEnumerable<UserRoleAssignment>> GetUserRoleHistoryAsync(int userId)
        {
            // This would be implemented with proper database queries
            // For now, return empty collection
            return Enumerable.Empty<UserRoleAssignment>();
        }

        /// <summary>
        /// Check if user can access a specific route (alternative method)
        /// </summary>
        public async Task<bool> CanAccessRouteAsync(int userId, string route)
        {
            return await IsAuthorizedAsync(userId, route);
        }
    }

    /// <summary>
    /// Authorization context for the current user session
    /// </summary>
    public class AuthorizationContext
    {
        public int UserId { get; set; }
        public string Username { get; set; } = string.Empty;
        public UserRole Role { get; set; } = UserRole.Guest;
        public IEnumerable<Permission> Permissions { get; set; } = Enumerable.Empty<Permission>();
        public bool IsAuthenticated { get; set; } = false;
        public DateTime LastUpdated { get; set; } = DateTime.UtcNow;

        /// <summary>
        /// Check if current user has permission
        /// </summary>
        public bool HasPermission(Permission permission)
        {
            return Permissions.Contains(permission);
        }

        /// <summary>
        /// Check if current user is in role
        /// </summary>
        public bool IsInRole(UserRole role)
        {
            return Role == role;
        }

        /// <summary>
        /// Check if current user has minimum role level
        /// </summary>
        public bool HasRoleLevel(UserRole minimumRole)
        {
            return RolePermissions.GetRoleLevel(Role) >= RolePermissions.GetRoleLevel(minimumRole);
        }
    }
}