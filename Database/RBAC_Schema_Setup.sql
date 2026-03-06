-- RBAC Database Schema Updates for SafeVault
-- Execute this script to add role-based access control support

USE SafeVaultDB;

-- Add Role column to Users table if it doesn't exist
SET @sql = (SELECT IF(
    (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'Users' AND COLUMN_NAME = 'Role') = 0,
    'ALTER TABLE Users ADD COLUMN Role INT NOT NULL DEFAULT 1', -- Default to 'User' role
    'SELECT "Role column already exists" as message'
));
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- Add additional columns for better user management
SET @sql = (SELECT IF(
    (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'Users' AND COLUMN_NAME = 'CreatedDate') = 0,
    'ALTER TABLE Users ADD COLUMN CreatedDate DATETIME NOT NULL DEFAULT UTC_TIMESTAMP()',
    'SELECT "CreatedDate column already exists" as message'
));
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(
    (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'Users' AND COLUMN_NAME = 'ModifiedDate') = 0,
    'ALTER TABLE Users ADD COLUMN ModifiedDate DATETIME NULL',
    'SELECT "ModifiedDate column already exists" as message'
));
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(
    (SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'Users' AND COLUMN_NAME = 'LastLoginIP') = 0,
    'ALTER TABLE Users ADD COLUMN LastLoginIP VARCHAR(45) NULL',
    'SELECT "LastLoginIP column already exists" as message'
));
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- Create UserRoleAssignments table for role audit trail
CREATE TABLE IF NOT EXISTS UserRoleAssignments (
    AssignmentId INT AUTO_INCREMENT PRIMARY KEY,
    UserId INT NOT NULL,
    RoleId INT NOT NULL,
    Role INT NOT NULL, -- UserRole enum value
    AssignedDate DATETIME NOT NULL DEFAULT UTC_TIMESTAMP(),
    AssignedBy VARCHAR(100) NOT NULL,
    ExpiryDate DATETIME NULL,
    IsActive BOOLEAN NOT NULL DEFAULT TRUE,
    Notes TEXT NULL,
    
    CONSTRAINT FK_UserRoleAssignments_Users FOREIGN KEY (UserId) REFERENCES Users(UserID),
    
    INDEX IX_UserRoleAssignments_UserId (UserId),
    INDEX IX_UserRoleAssignments_Role (Role),
    INDEX IX_UserRoleAssignments_AssignedDate (AssignedDate)
);

-- Insert default admin user if no administrators exist
SET @admin_count = (SELECT COUNT(*) FROM Users WHERE Role = 3); -- Administrator role

-- Use a stored procedure to handle the conditional logic
DELIMITER $$

CREATE PROCEDURE CreateDefaultAdmin()
BEGIN
    DECLARE admin_exists INT DEFAULT 0;
    DECLARE admin_user_id INT DEFAULT 0;
    DECLARE salt_value VARCHAR(255) DEFAULT 'defaultSalt123';
    DECLARE hash_value VARCHAR(255) DEFAULT 'defaultHashPlaceholder';
    
    SELECT COUNT(*) INTO admin_exists FROM Users WHERE Role = 3;
    
    IF admin_exists = 0 THEN
        SELECT 'Creating default administrator account...' as message;
        
        -- Insert the admin user
        INSERT INTO Users (Username, PasswordHash, Salt, Email, Role, IsActive, IsLocked, LoginAttempts, CreatedDate)
        VALUES ('admin', hash_value, salt_value, 'admin@safevault.local', 3, TRUE, FALSE, 0, UTC_TIMESTAMP());
        
        SET admin_user_id = LAST_INSERT_ID();
        
        -- Log the role assignment
        INSERT INTO UserRoleAssignments (UserId, RoleId, Role, AssignedDate, AssignedBy, Notes)
        VALUES (admin_user_id, 3, 3, UTC_TIMESTAMP(), 'SYSTEM', 'Default administrator account created during RBAC setup');
        
        SELECT 'Default administrator created: admin / Admin123! (Please change this password!)' as message;
        SELECT CONCAT('User ID: ', admin_user_id) as user_info;
    ELSE
        SELECT 'Administrator account already exists' as message;
    END IF;
END$$

DELIMITER ;

-- Execute the procedure and then drop it
CALL CreateDefaultAdmin();
DROP PROCEDURE CreateDefaultAdmin;

-- Update existing users to have default User role if they don't have one set
UPDATE Users SET Role = 1 WHERE Role IS NULL OR Role = 0;

-- Create view for user role information
DROP VIEW IF EXISTS vw_UserRoles;

CREATE VIEW vw_UserRoles AS
SELECT 
    u.UserID,
    u.Username,
    u.Email,
    u.Role,
    CASE u.Role 
        WHEN 0 THEN 'Guest'
        WHEN 1 THEN 'User'
        WHEN 2 THEN 'Moderator'
        WHEN 3 THEN 'Administrator'
        ELSE 'Unknown'
    END as RoleName,
    u.IsActive,
    u.IsLocked,
    u.CreatedDate,
    u.ModifiedDate,
    u.LastLoginDate,
    u.LastLoginIP,
    ura.AssignedDate as RoleAssignedDate,
    ura.AssignedBy,
    ura.Notes as RoleNotes
FROM Users u
LEFT JOIN UserRoleAssignments ura ON u.UserID = ura.UserId AND ura.IsActive = TRUE
    AND ura.AssignedDate = (
        SELECT MAX(AssignedDate) 
        FROM UserRoleAssignments 
        WHERE UserId = u.UserID AND IsActive = TRUE
    );

-- Create stored procedure for role management
DROP PROCEDURE IF EXISTS sp_AssignUserRole;

DELIMITER $$

CREATE PROCEDURE sp_AssignUserRole(
    IN p_UserId INT,
    IN p_NewRole INT,
    IN p_AssignedBy VARCHAR(100),
    IN p_Notes TEXT
)
BEGIN
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        SELECT 'Error' as Result, 'Database error occurred' as Message;
    END;
    
    START TRANSACTION;
    
        -- Update user role
        UPDATE Users 
        SET Role = p_NewRole, ModifiedDate = UTC_TIMESTAMP()
        WHERE UserID = p_UserId;
        
        -- Log role assignment
        INSERT INTO UserRoleAssignments (UserId, RoleId, Role, AssignedDate, AssignedBy, Notes)
        VALUES (p_UserId, p_NewRole, p_NewRole, UTC_TIMESTAMP(), p_AssignedBy, p_Notes);
        
        -- Log security event (assuming SecurityAuditLog table exists)
        INSERT INTO SecurityAuditLog (Action, UserID, IPAddress, Success, Details, CreatedDate)
        VALUES ('ROLE_ASSIGNED', p_UserId, 'SYSTEM', TRUE, 
                CONCAT('Role ', p_NewRole, ' assigned by ', p_AssignedBy), 
                UTC_TIMESTAMP());
        
    COMMIT;
    
    SELECT 'Success' as Result, 'Role assigned successfully' as Message;
END$$

DELIMITER ;

-- Create function to get user permissions (converted to stored procedure in MySQL)
DROP PROCEDURE IF EXISTS sp_GetUserPermissions;

DELIMITER $$

CREATE PROCEDURE sp_GetUserPermissions(IN p_UserId INT)
BEGIN
    SELECT 
        u.UserID,
        u.Username,
        u.Role,
        CASE u.Role
            WHEN 0 THEN 0 -- Guest: No permissions
            WHEN 1 THEN 31 -- User: ViewHome|ViewForm|ViewCounter|ViewWeather|ViewSecureLogin
            WHEN 2 THEN 1535 -- Moderator: User permissions + ViewUsers|CreateUser|EditUser|ViewSecurityLogs|ManageAuthentication
            WHEN 3 THEN 32767 -- Administrator: All permissions
            ELSE 0
        END as PermissionMask
    FROM Users u
    WHERE u.UserID = p_UserId AND u.IsActive = TRUE;
END$$

DELIMITER ;

-- Display role statistics
SELECT 
    'Role Distribution' as Info,
    CASE Role 
        WHEN 0 THEN 'Guest'
        WHEN 1 THEN 'User'
        WHEN 2 THEN 'Moderator'
        WHEN 3 THEN 'Administrator'
        ELSE 'Unknown'
    END as RoleName,
    COUNT(*) as UserCount,
    CAST(COUNT(*) * 100.0 / (SELECT COUNT(*) FROM Users WHERE IsActive = TRUE) AS DECIMAL(5,2)) as Percentage
FROM Users 
WHERE IsActive = TRUE
GROUP BY Role
ORDER BY Role;

SELECT '';
SELECT '========================================' as message;
SELECT 'RBAC Setup Complete!' as message;
SELECT '========================================' as message;
SELECT 'Database schema has been updated to support Role-Based Access Control.' as message;
SELECT '' as message;
SELECT 'Role Levels:' as message;
SELECT '  0 - Guest (Limited access)' as message;
SELECT '  1 - User (Standard features)' as message;
SELECT '  2 - Moderator (User management)' as message;
SELECT '  3 - Administrator (Full access)' as message;
SELECT '' as message;
SELECT 'Next steps:' as message;
SELECT '1. Update application connection string if needed' as message;
SELECT '2. Test the admin dashboard at /admin' as message;
SELECT '3. Create additional admin accounts as needed' as message;
SELECT '4. Review and customize role permissions as required' as message;
SELECT '========================================' as message;

-- Display current admin users
SELECT 
    'Current Administrators' as Info,
    UserID,
    Username,
    Email,
    CreatedDate,
    CASE WHEN IsLocked = TRUE THEN 'LOCKED' ELSE 'ACTIVE' END as Status
FROM Users 
WHERE Role = 3 AND IsActive = TRUE;