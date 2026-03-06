using System.ComponentModel.DataAnnotations;
using SafeVault.Validation;
using SafeVault.Authorization;

namespace SafeVault.Models
{
    public class User
    {
        public int UserId { get; set; }

        [Required(ErrorMessage = "Username is required")]
        [StringLength(50, MinimumLength = 3, ErrorMessage = "Username must be between 3 and 50 characters")]
        [RegularExpression(@"^[a-zA-Z0-9_]+$", ErrorMessage = "Username can only contain letters, numbers, and underscores")]
        [NoMaliciousContent]
        [SqlSafe]
        public string Username { get; set; } = string.Empty;

        [Required(ErrorMessage = "Email is required")]
        [EmailAddress(ErrorMessage = "Please enter a valid email address")]
        [StringLength(100, ErrorMessage = "Email cannot exceed 100 characters")]
        [NoMaliciousContent]
        public string Email { get; set; } = string.Empty;

        [StringLength(500, ErrorMessage = "Comments cannot exceed 500 characters")]
        [SafeHtml]
        [NoMaliciousContent]
        [SqlSafe]
        public string? Comments { get; set; }

        // Role-based access control properties
        public UserRole Role { get; set; } = UserRole.User;
        
        public DateTime CreatedDate { get; set; } = DateTime.UtcNow;
        
        public DateTime? ModifiedDate { get; set; }
        
        public bool IsActive { get; set; } = true;
        
        public bool IsLocked { get; set; } = false;
        
        public int LoginAttempts { get; set; } = 0;
        
        public DateTime? LastLoginDate { get; set; }
        
        public string? LastLoginIP { get; set; }

        // Role-related methods
        /// <summary>
        /// Check if user has a specific permission
        /// </summary>
        public bool HasPermission(Permission permission)
        {
            return RolePermissions.HasPermission(Role, permission);
        }

        /// <summary>
        /// Check if user has any of the specified permissions
        /// </summary>
        public bool HasAnyPermission(params Permission[] permissions)
        {
            return permissions.Any(p => HasPermission(p));
        }

        /// <summary>
        /// Check if user has all of the specified permissions
        /// </summary>
        public bool HasAllPermissions(params Permission[] permissions)
        {
            return permissions.All(p => HasPermission(p));
        }

        /// <summary>
        /// Check if user is in a specific role
        /// </summary>
        public bool IsInRole(UserRole role)
        {
            return Role == role;
        }

        /// <summary>
        /// Check if user is in any of the specified roles
        /// </summary>
        public bool IsInAnyRole(params UserRole[] roles)
        {
            return roles.Contains(Role);
        }

        /// <summary>
        /// Check if user has a role higher than or equal to the specified role
        /// </summary>
        public bool HasRoleLevel(UserRole minimumRole)
        {
            return RolePermissions.GetRoleLevel(Role) >= RolePermissions.GetRoleLevel(minimumRole);
        }

        /// <summary>
        /// Get user's role display name
        /// </summary>
        public string GetRoleDisplayName()
        {
            var descriptions = RolePermissions.GetRoleDescriptions();
            return descriptions.ContainsKey(Role) ? descriptions[Role] : Role.ToString();
        }

        /// <summary>
        /// Get all permissions for this user's role
        /// </summary>
        public IEnumerable<Permission> GetUserPermissions()
        {
            var rolePermissions = RolePermissions.GetDefaultPermissions(Role);
            return Enum.GetValues<Permission>()
                      .Where(p => p != Permission.None && (rolePermissions & p) == p);
        }
    }
}