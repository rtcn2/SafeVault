using System.ComponentModel.DataAnnotations;

namespace SafeVault.Authorization
{
    /// <summary>
    /// Defines the available user roles in the SafeVault system
    /// Each role has specific permissions and access levels
    /// </summary>
    public enum UserRole
    {
        /// <summary>
        /// Guest user - Limited read-only access
        /// </summary>
        [Display(Name = "Guest", Description = "Limited read-only access")]
        Guest = 0,

        /// <summary>
        /// Regular user - Standard application features
        /// </summary>
        [Display(Name = "User", Description = "Standard application features")]
        User = 1,

        /// <summary>
        /// Moderator - User management and content moderation
        /// </summary>
        [Display(Name = "Moderator", Description = "User management and content moderation")]
        Moderator = 2,

        /// <summary>
        /// Administrator - Full system access and configuration
        /// </summary>
        [Display(Name = "Administrator", Description = "Full system access and configuration")]
        Administrator = 3
    }

    /// <summary>
    /// Defines specific permissions that can be assigned to roles
    /// </summary>
    [Flags]
    public enum Permission
    {
        None = 0,
        
        // Basic permissions
        ViewHome = 1,
        ViewForm = 2,
        ViewCounter = 4,
        ViewWeather = 8,
        
        // User management permissions
        ViewUsers = 16,
        CreateUser = 32,
        EditUser = 64,
        DeleteUser = 128,
        
        // Security permissions
        ViewSecurityLogs = 256,
        ManageAuthentication = 512,
        ViewSecureLogin = 1024,
        
        // Administrative permissions
        ViewAdminDashboard = 2048,
        ManageRoles = 4096,
        ManageSystem = 8192,
        ViewAuditLogs = 16384,
        
        // All permissions (for administrators)
        All = ViewHome | ViewForm | ViewCounter | ViewWeather | 
              ViewUsers | CreateUser | EditUser | DeleteUser |
              ViewSecurityLogs | ManageAuthentication | ViewSecureLogin |
              ViewAdminDashboard | ManageRoles | ManageSystem | ViewAuditLogs
    }

    /// <summary>
    /// User role with associated permissions
    /// </summary>
    public class RoleInfo
    {
        public int RoleId { get; set; }
        public UserRole Role { get; set; }
        public string RoleName => Role.ToString();
        public string Description { get; set; } = string.Empty;
        public Permission Permissions { get; set; }
        public DateTime CreatedDate { get; set; }
        public DateTime? ModifiedDate { get; set; }
        public bool IsActive { get; set; } = true;

        /// <summary>
        /// Check if this role has a specific permission
        /// </summary>
        public bool HasPermission(Permission permission)
        {
            return (Permissions & permission) == permission;
        }

        /// <summary>
        /// Get all permissions for this role as a list
        /// </summary>
        public IEnumerable<Permission> GetPermissions()
        {
            return Enum.GetValues<Permission>()
                      .Where(p => p != Permission.None && HasPermission(p));
        }
    }

    /// <summary>
    /// User role assignment
    /// </summary>
    public class UserRoleAssignment
    {
        public int AssignmentId { get; set; }
        public int UserId { get; set; }
        public int RoleId { get; set; }
        public UserRole Role { get; set; }
        public DateTime AssignedDate { get; set; }
        public string AssignedBy { get; set; } = string.Empty;
        public DateTime? ExpiryDate { get; set; }
        public bool IsActive { get; set; } = true;
        public string? Notes { get; set; }
    }

    /// <summary>
    /// Role management result
    /// </summary>
    public class RoleManagementResult
    {
        public bool Success { get; set; }
        public string Message { get; set; } = string.Empty;
        public UserRoleAssignment? Assignment { get; set; }
        public List<string> Errors { get; set; } = new();
    }
}