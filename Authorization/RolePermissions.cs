using System.Collections.ObjectModel;

namespace SafeVault.Authorization
{
    /// <summary>
    /// Defines default permissions for each role in the SafeVault system
    /// This provides a centralized configuration for role-based access control
    /// </summary>
    public static class RolePermissions
    {
        /// <summary>
        /// Default permission assignments for each role
        /// </summary>
        private static readonly Dictionary<UserRole, Permission> _defaultPermissions = new()
        {
            [UserRole.Guest] = Permission.ViewHome | Permission.ViewCounter,
            
            [UserRole.User] = Permission.ViewHome | Permission.ViewForm | Permission.ViewCounter | 
                             Permission.ViewWeather | Permission.ViewSecureLogin,
            
            [UserRole.Moderator] = Permission.ViewHome | Permission.ViewForm | Permission.ViewCounter | 
                                  Permission.ViewWeather | Permission.ViewUsers | Permission.CreateUser | 
                                  Permission.EditUser | Permission.ViewSecurityLogs | 
                                  Permission.ManageAuthentication | Permission.ViewSecureLogin,
            
            [UserRole.Administrator] = Permission.All
        };

        /// <summary>
        /// Role hierarchy - higher roles inherit permissions from lower roles
        /// </summary>
        private static readonly Dictionary<UserRole, int> _roleHierarchy = new()
        {
            [UserRole.Guest] = 0,
            [UserRole.User] = 1,
            [UserRole.Moderator] = 2,
            [UserRole.Administrator] = 3
        };

        /// <summary>
        /// Get default permissions for a specific role
        /// </summary>
        public static Permission GetDefaultPermissions(UserRole role)
        {
            return _defaultPermissions.GetValueOrDefault(role, Permission.None);
        }

        /// <summary>
        /// Check if a role has a specific permission
        /// </summary>
        public static bool HasPermission(UserRole role, Permission permission)
        {
            var rolePermissions = GetDefaultPermissions(role);
            return (rolePermissions & permission) == permission;
        }

        /// <summary>
        /// Get all available roles with their descriptions
        /// </summary>
        public static ReadOnlyDictionary<UserRole, string> GetRoleDescriptions()
        {
            var descriptions = new Dictionary<UserRole, string>
            {
                [UserRole.Guest] = "Limited read-only access to basic features",
                [UserRole.User] = "Standard user with access to main application features",
                [UserRole.Moderator] = "Enhanced user with user management and moderation capabilities",
                [UserRole.Administrator] = "Full system administrator with complete access"
            };
            
            return new ReadOnlyDictionary<UserRole, string>(descriptions);
        }

        /// <summary>
        /// Check if one role is higher than another in the hierarchy
        /// </summary>
        public static bool IsHigherRole(UserRole role1, UserRole role2)
        {
            return _roleHierarchy[role1] > _roleHierarchy[role2];
        }

        /// <summary>
        /// Get the role hierarchy level
        /// </summary>
        public static int GetRoleLevel(UserRole role)
        {
            return _roleHierarchy.GetValueOrDefault(role, 0);
        }

        /// <summary>
        /// Get all permissions as a formatted list for display
        /// </summary>
        public static List<PermissionInfo> GetAllPermissions()
        {
            return Enum.GetValues<Permission>()
                      .Where(p => p != Permission.None && p != Permission.All)
                      .Select(p => new PermissionInfo
                      {
                          Permission = p,
                          Name = p.ToString(),
                          Description = GetPermissionDescription(p),
                          Category = GetPermissionCategory(p)
                      })
                      .OrderBy(p => p.Category)
                      .ThenBy(p => p.Name)
                      .ToList();
        }

        /// <summary>
        /// Get description for a specific permission
        /// </summary>
        private static string GetPermissionDescription(Permission permission)
        {
            return permission switch
            {
                Permission.ViewHome => "Access to home page",
                Permission.ViewForm => "Access to user registration form",
                Permission.ViewCounter => "Access to counter functionality",
                Permission.ViewWeather => "Access to weather information",
                Permission.ViewUsers => "View user lists and profiles",
                Permission.CreateUser => "Create new user accounts",
                Permission.EditUser => "Edit existing user accounts",
                Permission.DeleteUser => "Delete user accounts",
                Permission.ViewSecurityLogs => "View security audit logs",
                Permission.ManageAuthentication => "Manage authentication settings",
                Permission.ViewSecureLogin => "Access advanced login features",
                Permission.ViewAdminDashboard => "Access administrative dashboard",
                Permission.ManageRoles => "Manage user roles and permissions",
                Permission.ManageSystem => "System configuration and settings",
                Permission.ViewAuditLogs => "View comprehensive audit logs",
                _ => "Unknown permission"
            };
        }

        /// <summary>
        /// Get category for grouping permissions
        /// </summary>
        private static string GetPermissionCategory(Permission permission)
        {
            return permission switch
            {
                Permission.ViewHome or Permission.ViewForm or Permission.ViewCounter or Permission.ViewWeather => "Basic Access",
                Permission.ViewUsers or Permission.CreateUser or Permission.EditUser or Permission.DeleteUser => "User Management",
                Permission.ViewSecurityLogs or Permission.ManageAuthentication or Permission.ViewSecureLogin => "Security",
                Permission.ViewAdminDashboard or Permission.ManageRoles or Permission.ManageSystem or Permission.ViewAuditLogs => "Administration",
                _ => "Other"
            };
        }

        /// <summary>
        /// Create default role information
        /// </summary>
        public static List<RoleInfo> CreateDefaultRoles()
        {
            return Enum.GetValues<UserRole>()
                      .Select(role => new RoleInfo
                      {
                          Role = role,
                          Description = GetRoleDescriptions()[role],
                          Permissions = GetDefaultPermissions(role),
                          CreatedDate = DateTime.UtcNow,
                          IsActive = true
                      })
                      .ToList();
        }
    }

    /// <summary>
    /// Permission information for display purposes
    /// </summary>
    public class PermissionInfo
    {
        public Permission Permission { get; set; }
        public string Name { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public string Category { get; set; } = string.Empty;
    }
}