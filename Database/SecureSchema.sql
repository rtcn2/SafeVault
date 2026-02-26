-- Enhanced secure database schema for SafeVault
-- Created: February 26, 2026
-- Purpose: Secure database design with parameterized query support

-- Enhanced Users table with security features
CREATE TABLE Users (
    UserID INT PRIMARY KEY AUTO_INCREMENT,
    Username VARCHAR(50) NOT NULL UNIQUE,
    Email VARCHAR(100) NOT NULL UNIQUE,
    PasswordHash VARCHAR(255) NOT NULL,
    Salt VARCHAR(255) NOT NULL,
    Comments TEXT,
    IsActive BOOLEAN DEFAULT TRUE,
    IsLocked BOOLEAN DEFAULT FALSE,
    LoginAttempts INT DEFAULT 0,
    LastLoginDate DATETIME NULL,
    LastFailedLoginDate DATETIME NULL,
    CreatedDate DATETIME DEFAULT CURRENT_TIMESTAMP,
    ModifiedDate DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    CreatedBy VARCHAR(50),
    ModifiedBy VARCHAR(50),
    
    INDEX idx_username (Username),
    INDEX idx_email (Email),
    INDEX idx_active (IsActive),
    INDEX idx_created (CreatedDate)
);

-- Authentication tokens for secure session management
CREATE TABLE AuthTokens (
    TokenID INT PRIMARY KEY AUTO_INCREMENT,
    UserID INT NOT NULL,
    TokenValue VARCHAR(255) NOT NULL UNIQUE,
    TokenType ENUM('LOGIN', 'RESET', 'API') DEFAULT 'LOGIN',
    ExpiresAt DATETIME NOT NULL,
    IsRevoked BOOLEAN DEFAULT FALSE,
    CreatedDate DATETIME DEFAULT CURRENT_TIMESTAMP,
    CreatedIP VARCHAR(45),
    UserAgent TEXT,
    
    FOREIGN KEY (UserID) REFERENCES Users(UserID) ON DELETE CASCADE,
    INDEX idx_token (TokenValue),
    INDEX idx_user_token (UserID, TokenValue),
    INDEX idx_expires (ExpiresAt)
);

-- Security audit log for tracking user activities
CREATE TABLE SecurityAuditLog (
    LogID INT PRIMARY KEY AUTO_INCREMENT,
    UserID INT NULL,
    Action VARCHAR(100) NOT NULL,
    Details TEXT,
    IPAddress VARCHAR(45),
    UserAgent TEXT,
    Success BOOLEAN NOT NULL,
    CreatedDate DATETIME DEFAULT CURRENT_TIMESTAMP,
    
    FOREIGN KEY (UserID) REFERENCES Users(UserID) ON DELETE SET NULL,
    INDEX idx_user_action (UserID, Action),
    INDEX idx_created (CreatedDate),
    INDEX idx_success (Success)
);

-- User search history (for analytical purposes)
CREATE TABLE UserSearchHistory (
    SearchID INT PRIMARY KEY AUTO_INCREMENT,
    UserID INT NULL,
    SearchTerm VARCHAR(255) NOT NULL,
    SearchType VARCHAR(50) NOT NULL,
    ResultCount INT DEFAULT 0,
    ExecutionTime DECIMAL(10,4) DEFAULT 0,
    CreatedDate DATETIME DEFAULT CURRENT_TIMESTAMP,
    IPAddress VARCHAR(45),
    
    FOREIGN KEY (UserID) REFERENCES Users(UserID) ON DELETE SET NULL,
    INDEX idx_user_search (UserID, CreatedDate),
    INDEX idx_search_term (SearchTerm),
    INDEX idx_search_type (SearchType)
);