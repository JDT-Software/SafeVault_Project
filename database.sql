-- SafeVault Database Schema
-- This schema includes security best practices
-- Activity 2: Authentication and Authorization

-- ============================================
-- STEP 1: Create Roles and Permissions Tables
-- ============================================

-- Create Roles table for RBAC
CREATE TABLE Roles (
    RoleID INT PRIMARY KEY AUTO_INCREMENT,
    RoleName VARCHAR(50) NOT NULL UNIQUE,
    Description VARCHAR(255),
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    
    CONSTRAINT chk_role_name CHECK (CHAR_LENGTH(RoleName) >= 3)
);

-- Create Permissions table
CREATE TABLE Permissions (
    PermissionID INT PRIMARY KEY AUTO_INCREMENT,
    PermissionName VARCHAR(100) NOT NULL UNIQUE,
    Description VARCHAR(255),
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    
    CONSTRAINT chk_permission_name CHECK (CHAR_LENGTH(PermissionName) >= 3)
);

-- Create RolePermissions junction table (many-to-many)
CREATE TABLE RolePermissions (
    RoleID INT NOT NULL,
    PermissionID INT NOT NULL,
    GrantedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    
    PRIMARY KEY (RoleID, PermissionID),
    FOREIGN KEY (RoleID) REFERENCES Roles(RoleID) ON DELETE CASCADE,
    FOREIGN KEY (PermissionID) REFERENCES Permissions(PermissionID) ON DELETE CASCADE
);

-- ============================================
-- STEP 2: Update Users Table for Authentication
-- ============================================

-- Create Users table with proper constraints
CREATE TABLE Users (
    UserID INT PRIMARY KEY AUTO_INCREMENT,
    Username VARCHAR(50) NOT NULL UNIQUE,
    Email VARCHAR(100) NOT NULL UNIQUE,
    PasswordHash VARCHAR(255) NOT NULL,  -- Store hashed passwords only
    Salt VARCHAR(255) NOT NULL,          -- Salt for password hashing
    RoleID INT NOT NULL DEFAULT 2,       -- Default to "User" role
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    UpdatedAt DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    IsActive BOOLEAN DEFAULT TRUE,
    FailedLoginAttempts INT DEFAULT 0,
    LastLoginAt DATETIME NULL,
    LockedUntil DATETIME NULL,           -- Account lockout timestamp
    
    -- Constraints
    CONSTRAINT chk_username_length CHECK (CHAR_LENGTH(Username) >= 3),
    CONSTRAINT chk_email_format CHECK (Email LIKE '%@%.%'),
    FOREIGN KEY (RoleID) REFERENCES Roles(RoleID)
);

-- Create index for faster lookups
CREATE INDEX idx_username ON Users(Username);
CREATE INDEX idx_email ON Users(Email);
CREATE INDEX idx_user_role ON Users(RoleID);

-- ============================================
-- STEP 3: Create Sessions Table
-- ============================================

CREATE TABLE Sessions (
    SessionID INT PRIMARY KEY AUTO_INCREMENT,
    UserID INT NOT NULL,
    SessionToken VARCHAR(255) NOT NULL UNIQUE,
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    ExpiresAt DATETIME NOT NULL,
    LastActivityAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    IPAddress VARCHAR(45),
    UserAgent VARCHAR(500),
    IsActive BOOLEAN DEFAULT TRUE,
    
    FOREIGN KEY (UserID) REFERENCES Users(UserID) ON DELETE CASCADE,
    CONSTRAINT chk_expires_after_created CHECK (ExpiresAt > CreatedAt)
);

-- Create indexes for session management
CREATE INDEX idx_session_token ON Sessions(SessionToken);
CREATE INDEX idx_session_user ON Sessions(UserID);
CREATE INDEX idx_session_expiry ON Sessions(ExpiresAt);

-- Create AuditLog table to track security events
CREATE TABLE AuditLog (
    LogID INT PRIMARY KEY AUTO_INCREMENT,
    UserID INT NULL,
    Action VARCHAR(100) NOT NULL,
    IPAddress VARCHAR(45),
    UserAgent VARCHAR(500),
    Timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    Success BOOLEAN,
    ErrorMessage TEXT NULL,
    
    FOREIGN KEY (UserID) REFERENCES Users(UserID) ON DELETE SET NULL
);

-- Create index for audit log queries
CREATE INDEX idx_audit_timestamp ON AuditLog(Timestamp);
CREATE INDEX idx_audit_userid ON AuditLog(UserID);

-- Create FinancialRecords table for sensitive data
CREATE TABLE FinancialRecords (
    RecordID INT PRIMARY KEY AUTO_INCREMENT,
    UserID INT NOT NULL,
    AccountNumber VARCHAR(255) NOT NULL,  -- Should be encrypted
    AccountType VARCHAR(50) NOT NULL,
    Balance DECIMAL(15, 2) NOT NULL,
    Currency VARCHAR(3) DEFAULT 'USD',
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    UpdatedAt DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    FOREIGN KEY (UserID) REFERENCES Users(UserID) ON DELETE CASCADE
);

-- Create index for financial records
CREATE INDEX idx_financial_userid ON FinancialRecords(UserID);

-- ============================================
-- STEP 4: Insert Default Roles
-- ============================================

INSERT INTO Roles (RoleName, Description) VALUES
('Admin', 'Full system access - can manage users, roles, and system settings'),
('User', 'Standard user - can access personal features and data'),
('Guest', 'Limited access - can view public content only'),
('Moderator', 'Can moderate content and view user profiles');

-- ============================================
-- STEP 5: Insert Default Permissions
-- ============================================

INSERT INTO Permissions (PermissionName, Description) VALUES
-- Admin permissions
('ViewAdminDashboard', 'Access the administrative dashboard'),
('ManageUsers', 'Create, edit, and delete user accounts'),
('ManageRoles', 'Create and modify roles and permissions'),
('ViewAuditLogs', 'View security and audit logs'),
('DeleteUsers', 'Permanently delete user accounts'),
('ManageSystem', 'Modify system settings and configuration'),

-- User permissions
('ViewOwnProfile', 'View own user profile'),
('EditOwnProfile', 'Edit own user profile'),
('ViewFinancialRecords', 'View own financial records'),
('CreateFinancialRecords', 'Create new financial records'),
('EditFinancialRecords', 'Edit own financial records'),
('DeleteFinancialRecords', 'Delete own financial records'),

-- Moderator permissions
('ViewAllProfiles', 'View all user profiles'),
('ModerateContent', 'Moderate user-generated content');

-- ============================================
-- STEP 6: Assign Permissions to Roles
-- ============================================

-- Admin role gets all permissions
INSERT INTO RolePermissions (RoleID, PermissionID)
SELECT 1, PermissionID FROM Permissions;

-- User role gets standard user permissions
INSERT INTO RolePermissions (RoleID, PermissionID)
SELECT 2, PermissionID FROM Permissions 
WHERE PermissionName IN (
    'ViewOwnProfile', 'EditOwnProfile', 
    'ViewFinancialRecords', 'CreateFinancialRecords', 
    'EditFinancialRecords', 'DeleteFinancialRecords'
);

-- Guest role gets minimal permissions
INSERT INTO RolePermissions (RoleID, PermissionID)
SELECT 3, PermissionID FROM Permissions 
WHERE PermissionName IN ('ViewOwnProfile');

-- Moderator role gets moderator permissions
INSERT INTO RolePermissions (RoleID, PermissionID)
SELECT 4, PermissionID FROM Permissions 
WHERE PermissionName IN (
    'ViewOwnProfile', 'EditOwnProfile',
    'ViewAllProfiles', 'ModerateContent',
    'ViewFinancialRecords'
);

-- Example of secure stored procedures using parameterized queries
DELIMITER //

CREATE PROCEDURE InsertUser(
    IN p_Username VARCHAR(50),
    IN p_Email VARCHAR(100),
    IN p_PasswordHash VARCHAR(255),
    IN p_Salt VARCHAR(255)
)
BEGIN
    -- Input validation at database level
    IF CHAR_LENGTH(p_Username) < 3 OR CHAR_LENGTH(p_Username) > 50 THEN
        SIGNAL SQLSTATE '45000' 
        SET MESSAGE_TEXT = 'Username must be between 3 and 50 characters';
    END IF;
    
    IF p_Email NOT LIKE '%@%.%' THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Invalid email format';
    END IF;
    
    -- Insert user with parameterized values
    INSERT INTO Users (Username, Email, PasswordHash, Salt)
    VALUES (p_Username, p_Email, p_PasswordHash, p_Salt);
    
    SELECT LAST_INSERT_ID() AS UserID;
END //

CREATE PROCEDURE GetUserByUsername(
    IN p_Username VARCHAR(50)
)
BEGIN
    -- Parameterized query prevents SQL injection
    SELECT UserID, Username, Email, IsActive, CreatedAt, LastLoginAt
    FROM Users
    WHERE Username = p_Username AND IsActive = TRUE;
END //

CREATE PROCEDURE UpdateLoginAttempt(
    IN p_UserID INT,
    IN p_Success BOOLEAN
)
BEGIN
    IF p_Success THEN
        UPDATE Users 
        SET FailedLoginAttempts = 0,
            LastLoginAt = CURRENT_TIMESTAMP
        WHERE UserID = p_UserID;
    ELSE
        UPDATE Users 
        SET FailedLoginAttempts = FailedLoginAttempts + 1
        WHERE UserID = p_UserID;
    END IF;
END //

-- Secure parameterized query to authenticate user
CREATE PROCEDURE AuthenticateUser(
    IN p_Username VARCHAR(50),
    IN p_PasswordHash VARCHAR(255)
)
BEGIN
    -- Uses parameterized inputs to prevent SQL injection
    SELECT UserID, Username, Email, IsActive, FailedLoginAttempts
    FROM Users
    WHERE Username = p_Username 
        AND PasswordHash = p_PasswordHash
        AND IsActive = TRUE
        AND FailedLoginAttempts < 5;  -- Account lockout after 5 failed attempts
END //

-- Secure search query with parameterized input
CREATE PROCEDURE SearchUsersByEmail(
    IN p_EmailPattern VARCHAR(100)
)
BEGIN
    -- Parameterized query prevents SQL injection even with LIKE clause
    -- The pattern is passed as a parameter, not concatenated into the query
    SELECT UserID, Username, Email, CreatedAt
    FROM Users
    WHERE Email LIKE CONCAT('%', p_EmailPattern, '%')
        AND IsActive = TRUE
    LIMIT 50;  -- Limit results to prevent excessive data exposure
END //

-- Secure procedure to update user information
CREATE PROCEDURE UpdateUserEmail(
    IN p_UserID INT,
    IN p_NewEmail VARCHAR(100)
)
BEGIN
    -- Validate email format at database level
    IF p_NewEmail NOT LIKE '%@%.%' THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Invalid email format';
    END IF;
    
    -- Parameterized update prevents injection
    UPDATE Users
    SET Email = p_NewEmail,
        UpdatedAt = CURRENT_TIMESTAMP
    WHERE UserID = p_UserID;
    
    -- Log the change for audit purposes
    INSERT INTO AuditLog (UserID, Action, Success)
    VALUES (p_UserID, 'Email Updated', TRUE);
END //

-- Secure procedure to retrieve financial records
CREATE PROCEDURE GetFinancialRecordsByUser(
    IN p_UserID INT
)
BEGIN
    -- Parameterized query ensures only authorized user's data is retrieved
    SELECT RecordID, AccountType, Balance, Currency, CreatedAt
    FROM FinancialRecords
    WHERE UserID = p_UserID
    ORDER BY CreatedAt DESC;
END //

-- Secure procedure to insert financial record
CREATE PROCEDURE InsertFinancialRecord(
    IN p_UserID INT,
    IN p_AccountNumber VARCHAR(255),
    IN p_AccountType VARCHAR(50),
    IN p_Balance DECIMAL(15, 2),
    IN p_Currency VARCHAR(3)
)
BEGIN
    -- Validate inputs at database level
    IF p_Balance < 0 THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Balance cannot be negative';
    END IF;
    
    IF CHAR_LENGTH(p_Currency) != 3 THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Currency code must be exactly 3 characters';
    END IF;
    
    -- Insert with parameterized values
    INSERT INTO FinancialRecords (UserID, AccountNumber, AccountType, Balance, Currency)
    VALUES (p_UserID, p_AccountNumber, p_AccountType, p_Balance, p_Currency);
    
    SELECT LAST_INSERT_ID() AS RecordID;
END //

-- Secure logging procedure
CREATE PROCEDURE LogAuditEvent(
    IN p_UserID INT,
    IN p_Action VARCHAR(100),
    IN p_IPAddress VARCHAR(45),
    IN p_UserAgent VARCHAR(500),
    IN p_Success BOOLEAN,
    IN p_ErrorMessage TEXT
)
BEGIN
    -- All parameters are safely inserted without concatenation
    INSERT INTO AuditLog (UserID, Action, IPAddress, UserAgent, Success, ErrorMessage)
    VALUES (p_UserID, p_Action, p_IPAddress, p_UserAgent, p_Success, p_ErrorMessage);
END //

DELIMITER ;

-- Example queries showing the WRONG way (vulnerable to SQL injection) - DO NOT USE
-- These are commented out to show what to avoid:

/*
UNSAFE EXAMPLES - NEVER DO THIS:

-- VULNERABLE: String concatenation in application code
SELECT * FROM Users WHERE Username = '" + userInput + "'

-- VULNERABLE: Dynamic SQL without parameters
SET @query = CONCAT('SELECT * FROM Users WHERE Username = "', username, '"');
PREPARE stmt FROM @query;

-- VULNERABLE: Unparameterized LIKE clause
SELECT * FROM Users WHERE Email LIKE '%" + searchTerm + "%'
*/

-- Example of safe queries using parameters in application code (C#):
/*
SAFE C# EXAMPLE with ADO.NET:

using (SqlCommand cmd = new SqlCommand("GetUserByUsername", connection))
{
    cmd.CommandType = CommandType.StoredProcedure;
    cmd.Parameters.AddWithValue("@p_Username", username);  // Parameterized - SAFE
    
    using (SqlDataReader reader = cmd.ExecuteReader())
    {
        // Process results
    }
}

SAFE C# EXAMPLE with inline SQL (when stored procedures aren't preferred):

string query = "SELECT UserID, Username, Email FROM Users WHERE Username = @Username AND IsActive = @IsActive";
using (SqlCommand cmd = new SqlCommand(query, connection))
{
    cmd.Parameters.AddWithValue("@Username", username);      // Parameterized - SAFE
    cmd.Parameters.AddWithValue("@IsActive", true);          // Parameterized - SAFE
    
    using (SqlDataReader reader = cmd.ExecuteReader())
    {
        // Process results
    }
}
*/

-- ============================================
-- ACTIVITY 2: Authentication & Authorization Stored Procedures
-- ============================================

-- Register a new user with role assignment
CREATE PROCEDURE RegisterUserWithRole(
    IN p_Username VARCHAR(50),
    IN p_Email VARCHAR(100),
    IN p_PasswordHash VARCHAR(255),
    IN p_Salt VARCHAR(255),
    IN p_RoleName VARCHAR(50)
)
BEGIN
    DECLARE v_RoleID INT;
    
    -- Get the role ID
    SELECT RoleID INTO v_RoleID FROM Roles WHERE RoleName = p_RoleName;
    
    IF v_RoleID IS NULL THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Invalid role name';
    END IF;
    
    -- Input validation at database level
    IF CHAR_LENGTH(p_Username) < 3 OR CHAR_LENGTH(p_Username) > 50 THEN
        SIGNAL SQLSTATE '45000' 
        SET MESSAGE_TEXT = 'Username must be between 3 and 50 characters';
    END IF;
    
    IF p_Email NOT LIKE '%@%.%' THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Invalid email format';
    END IF;
    
    -- Insert user with role
    INSERT INTO Users (Username, Email, PasswordHash, Salt, RoleID)
    VALUES (p_Username, p_Email, p_PasswordHash, p_Salt, v_RoleID);
    
    SELECT LAST_INSERT_ID() AS UserID;
END //

-- Get user information for authentication
CREATE PROCEDURE GetUserForAuthentication(
    IN p_Username VARCHAR(50)
)
BEGIN
    SELECT 
        u.UserID, 
        u.Username, 
        u.Email,
        u.PasswordHash,
        u.Salt,
        u.IsActive,
        u.FailedLoginAttempts,
        u.LockedUntil,
        r.RoleName
    FROM Users u
    JOIN Roles r ON u.RoleID = r.RoleID
    WHERE u.Username = p_Username;
END //

-- Create a new session
CREATE PROCEDURE CreateSession(
    IN p_UserID INT,
    IN p_SessionToken VARCHAR(255),
    IN p_ExpiresAt DATETIME
)
BEGIN
    INSERT INTO Sessions (UserID, SessionToken, ExpiresAt)
    VALUES (p_UserID, p_SessionToken, p_ExpiresAt);
END //

-- Validate a session and return user info
CREATE PROCEDURE ValidateSession(
    IN p_SessionToken VARCHAR(255)
)
BEGIN
    SELECT 
        u.UserID,
        u.Username,
        u.Email,
        r.RoleName,
        s.CreatedAt
    FROM Sessions s
    JOIN Users u ON s.UserID = u.UserID
    JOIN Roles r ON u.RoleID = r.RoleID
    WHERE s.SessionToken = p_SessionToken
        AND s.IsActive = TRUE
        AND s.ExpiresAt > NOW()
        AND u.IsActive = TRUE;
    
    -- Update last activity
    UPDATE Sessions 
    SET LastActivityAt = NOW()
    WHERE SessionToken = p_SessionToken;
END //

-- Invalidate a session (logout)
CREATE PROCEDURE InvalidateSession(
    IN p_SessionToken VARCHAR(255)
)
BEGIN
    UPDATE Sessions 
    SET IsActive = FALSE
    WHERE SessionToken = p_SessionToken;
END //

-- Check if user has a specific permission
CREATE PROCEDURE CheckUserPermission(
    IN p_UserID INT,
    IN p_PermissionName VARCHAR(100)
)
BEGIN
    SELECT COUNT(*) AS HasPermission
    FROM Users u
    JOIN Roles r ON u.RoleID = r.RoleID
    JOIN RolePermissions rp ON r.RoleID = rp.RoleID
    JOIN Permissions p ON rp.PermissionID = p.PermissionID
    WHERE u.UserID = p_UserID 
        AND p.PermissionName = p_PermissionName
        AND u.IsActive = TRUE;
END //

-- Get all permissions for a user
CREATE PROCEDURE GetUserPermissions(
    IN p_UserID INT
)
BEGIN
    SELECT DISTINCT p.PermissionName, p.Description
    FROM Users u
    JOIN Roles r ON u.RoleID = r.RoleID
    JOIN RolePermissions rp ON r.RoleID = rp.RoleID
    JOIN Permissions p ON rp.PermissionID = p.PermissionID
    WHERE u.UserID = p_UserID
        AND u.IsActive = TRUE
    ORDER BY p.PermissionName;
END //

-- Get all permissions for a specific role
CREATE PROCEDURE GetRolePermissions(
    IN p_RoleName VARCHAR(50)
)
BEGIN
    SELECT p.PermissionID, p.PermissionName, p.Description
    FROM Roles r
    JOIN RolePermissions rp ON r.RoleID = rp.RoleID
    JOIN Permissions p ON rp.PermissionID = p.PermissionID
    WHERE r.RoleName = p_RoleName
    ORDER BY p.PermissionName;
END //

-- Assign a role to a user
CREATE PROCEDURE AssignRoleToUser(
    IN p_UserID INT,
    IN p_RoleName VARCHAR(50)
)
BEGIN
    DECLARE v_RoleID INT;
    
    -- Get the role ID
    SELECT RoleID INTO v_RoleID FROM Roles WHERE RoleName = p_RoleName;
    
    IF v_RoleID IS NULL THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Invalid role name';
    END IF;
    
    -- Update user's role
    UPDATE Users 
    SET RoleID = v_RoleID,
        UpdatedAt = NOW()
    WHERE UserID = p_UserID;
END //

DELIMITER ;

