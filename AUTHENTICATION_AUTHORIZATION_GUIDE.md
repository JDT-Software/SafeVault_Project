# SafeVault Authentication & Authorization Guide (Activity 2)

## 📋 Table of Contents
- [Overview](#overview)
- [Architecture](#architecture)
- [Password Hashing](#password-hashing)
- [Authentication System](#authentication-system)
- [Authorization System (RBAC)](#authorization-system-rbac)
- [Database Schema](#database-schema)
- [Security Features](#security-features)
- [Usage Examples](#usage-examples)
- [Testing](#testing)
- [Best Practices](#best-practices)

---

## Overview

Activity 2 implements a comprehensive authentication and role-based authorization system for SafeVault. This builds upon Activity 1's secure input validation and SQL injection prevention.

### Key Components
- **Password Hashing**: Argon2id algorithm for secure password storage
- **Authentication**: User registration, login, session management, account lockout
- **Authorization**: Role-Based Access Control (RBAC) with permissions
- **Security**: Defense in depth, constant-time comparisons, secure token generation

### Files Created
```
PasswordHashingService.cs           (257 lines) - Password hashing with Argon2id
AuthenticationService.cs            (450 lines) - Login, registration, sessions
AuthorizationService.cs             (350 lines) - RBAC, permission checking
database.sql                        (updated)   - Auth/authz tables & procedures
admin-dashboard.html                (350 lines) - Protected admin interface
AuthenticationAuthorizationTests.cs (500 lines) - Comprehensive test suite
```

---

## Architecture

### System Flow
```
User Registration → Password Hashing → Database Storage
                                    ↓
User Login → Credential Validation → Session Creation → Session Token
                                    ↓
Request → Session Validation → Role Check → Permission Check → Access Granted/Denied
```

### Security Layers
1. **Input Validation** (Activity 1): Validate all inputs before processing
2. **Password Hashing**: Argon2id with unique salts
3. **Authentication**: Verify credentials, manage sessions
4. **Authorization**: Check roles and permissions
5. **Audit Logging** (Activity 1): Track all authentication/authorization events

---

## Password Hashing

### Algorithm: Argon2id
**Why Argon2id?**
- Winner of Password Hashing Competition (2015)
- OWASP recommended algorithm
- Resistant to GPU/ASIC attacks
- Memory-hard and CPU-intensive

### Parameters
```csharp
Salt Length:        16 bytes (128 bits)
Hash Length:        32 bytes (256 bits)
Iterations:         3
Memory Size:        64 MB (65536 KB)
Parallelism:        4 threads
```

### Usage
```csharp
using SafeVault.Security;

// Hash a password
var (hash, salt) = PasswordHashingService.HashPassword("MyPassword123!");

// Verify a password
bool isValid = PasswordHashingService.VerifyPassword("MyPassword123!", hash, salt);

// Validate password strength
PasswordHashingService.ValidatePasswordStrength("WeakPass"); // Throws exception

// Calculate password strength (0-5)
int strength = PasswordHashingService.CalculatePasswordStrength("MyPassword123!");
```

### Password Requirements
- **Minimum Length**: 8 characters
- **Must Contain**:
  - At least 1 uppercase letter
  - At least 1 lowercase letter
  - At least 1 digit
  - At least 1 special character
- **Cannot Be**: Common passwords (password, 123456, etc.)

---

## Authentication System

### Features
✅ User Registration with role assignment  
✅ Secure Login with password verification  
✅ Session Management (24-hour expiration)  
✅ Account Lockout (5 failed attempts → 30-minute lockout)  
✅ Password Change with old password verification  
✅ Secure Token Generation (32-byte random)  
✅ User Agent Tracking  
✅ Logout with session invalidation  

### Registration
```csharp
using SafeVault.Services;

var authService = new AuthenticationService(connectionString);

// Register new user (default: User role)
int userId = authService.RegisterUser("john.doe", "john@example.com", "SecureP@ss123!");

// Register with specific role
int adminId = authService.RegisterUser("admin", "admin@example.com", "Admin123!", "Admin");
```

**Validation Applied:**
- Username: Alphanumeric + underscore, 3-30 chars
- Email: Valid email format
- Password: Meets strength requirements
- Role: Must exist in database

### Login
```csharp
// Login and create session
var user = authService.Login("john.doe", "SecureP@ss123!", "192.168.1.100");

// Access session information
Console.WriteLine($"User ID: {user.UserId}");
Console.WriteLine($"Username: {user.Username}");
Console.WriteLine($"Role: {user.Role}");
Console.WriteLine($"Session Token: {user.SessionToken}");
Console.WriteLine($"Session Expires: {user.SessionExpiry}");
```

**Security Features:**
- Constant-time password comparison (prevents timing attacks)
- Account lockout after 5 failed attempts
- Failed attempt tracking in database
- Session tokens are cryptographically secure
- IP address and user agent tracking

### Session Validation
```csharp
// Validate session token
var user = authService.ValidateSession("session-token-here");

if (user != null)
{
    // Session valid, user authenticated
    Console.WriteLine($"Authenticated as: {user.Username}");
}
else
{
    // Session invalid or expired
    Console.WriteLine("Please login again");
}
```

### Logout
```csharp
// Invalidate session
authService.Logout("session-token-here");
```

### Password Change
```csharp
// Change password (requires current password)
authService.ChangePassword(userId, "OldP@ss123!", "NewP@ss456!");
```

---

## Authorization System (RBAC)

### Role-Based Access Control

**4 Default Roles:**
1. **Admin**: Full system access, manage users, view audit logs
2. **User**: Standard user access, manage own profile
3. **Guest**: Limited read-only access
4. **Moderator**: Content moderation permissions

**14 System Permissions:**
```csharp
SystemPermissions.ViewAdminDashboard
SystemPermissions.ManageUsers
SystemPermissions.ManageRoles
SystemPermissions.ViewAuditLogs
SystemPermissions.ManageSystem
SystemPermissions.ViewOwnProfile
SystemPermissions.EditOwnProfile
SystemPermissions.ViewFinancialRecords
SystemPermissions.CreateFinancialRecords
SystemPermissions.EditFinancialRecords
SystemPermissions.DeleteFinancialRecords
SystemPermissions.ViewComments
SystemPermissions.CreateComments
SystemPermissions.ModerateContent
```

### Permission Checking
```csharp
using SafeVault.Services;

var authzService = new AuthorizationService(connectionString);

// Check if user has permission
bool canManageUsers = authzService.HasPermission(userId, SystemPermissions.ManageUsers);

if (canManageUsers)
{
    // Allow action
    Console.WriteLine("User can manage other users");
}

// Require permission (throws UnauthorizedAccessException if denied)
authzService.RequirePermission(userId, SystemPermissions.ViewAdminDashboard);
```

### Role Checking
```csharp
// Check if user has role
bool isAdmin = authzService.HasRole(userId, SystemRoles.Admin);

// Require role (throws UnauthorizedAccessException if user doesn't have role)
authzService.RequireRole(userId, SystemRoles.Admin);
```

### Role Assignment
```csharp
// Assign role to user (admin-only operation)
authzService.AssignRole(adminUserId, targetUserId, SystemRoles.Moderator);
```

### Declarative Authorization (Attributes)
```csharp
// Method-level permission requirement
[RequirePermission(SystemPermissions.ManageUsers)]
public void DeleteUser(int userId)
{
    // Only users with ManageUsers permission can execute
}

// Method-level role requirement
[RequireRole(SystemRoles.Admin)]
public void ViewSystemLogs()
{
    // Only Admin role can execute
}
```

### Get User Permissions
```csharp
// Get all permissions for a user
var permissions = authzService.GetUserPermissions(userId);

foreach (var permission in permissions)
{
    Console.WriteLine($"- {permission.PermissionName}: {permission.Description}");
}
```

---

## Database Schema

### New Tables

#### Roles Table
```sql
CREATE TABLE Roles (
    RoleID INT PRIMARY KEY AUTO_INCREMENT,
    RoleName VARCHAR(50) UNIQUE NOT NULL,
    Description VARCHAR(255),
    CreatedAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Default Roles
INSERT INTO Roles (RoleName, Description) VALUES
('Admin', 'Full system access'),
('User', 'Standard user access'),
('Guest', 'Limited read-only access'),
('Moderator', 'Content moderation permissions');
```

#### Permissions Table
```sql
CREATE TABLE Permissions (
    PermissionID INT PRIMARY KEY AUTO_INCREMENT,
    PermissionName VARCHAR(100) UNIQUE NOT NULL,
    Description VARCHAR(255),
    CreatedAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 14 default permissions defined
```

#### RolePermissions Table (Many-to-Many)
```sql
CREATE TABLE RolePermissions (
    RoleID INT NOT NULL,
    PermissionID INT NOT NULL,
    PRIMARY KEY (RoleID, PermissionID),
    FOREIGN KEY (RoleID) REFERENCES Roles(RoleID) ON DELETE CASCADE,
    FOREIGN KEY (PermissionID) REFERENCES Permissions(PermissionID) ON DELETE CASCADE
);
```

#### Sessions Table
```sql
CREATE TABLE Sessions (
    SessionID INT PRIMARY KEY AUTO_INCREMENT,
    UserID INT NOT NULL,
    SessionToken VARCHAR(500) UNIQUE NOT NULL,
    CreatedAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ExpiresAt TIMESTAMP NOT NULL,
    IPAddress VARCHAR(45),
    UserAgent VARCHAR(500),
    IsActive TINYINT(1) DEFAULT 1,
    FOREIGN KEY (UserID) REFERENCES Users(UserID) ON DELETE CASCADE,
    INDEX idx_session_token (SessionToken),
    INDEX idx_user_active (UserID, IsActive),
    INDEX idx_expiry (ExpiresAt)
);
```

### Updated Tables

#### Users Table (Enhanced)
```sql
ALTER TABLE Users ADD COLUMN RoleID INT DEFAULT 2;
ALTER TABLE Users ADD COLUMN LockedUntil TIMESTAMP NULL;
ALTER TABLE Users ADD CONSTRAINT fk_user_role 
    FOREIGN KEY (RoleID) REFERENCES Roles(RoleID);
```

### Stored Procedures

#### RegisterUserWithRole
```sql
CALL RegisterUserWithRole(
    'john.doe',           -- Username
    'john@example.com',   -- Email
    'hashedpassword',     -- Password hash
    'salt123',            -- Salt
    'User'                -- Role name
);
```

#### GetUserForAuthentication
```sql
CALL GetUserForAuthentication('john.doe');
-- Returns: UserID, Username, Email, PasswordHash, Salt, RoleID, RoleName, 
--          FailedLoginAttempts, LockedUntil
```

#### CreateSession
```sql
CALL CreateSession(
    1,                                -- UserID
    'secure-token-xyz',               -- Session token
    NOW() + INTERVAL 24 HOUR,         -- Expires at
    '192.168.1.100',                  -- IP address
    'Mozilla/5.0...'                  -- User agent
);
```

#### ValidateSession
```sql
CALL ValidateSession('secure-token-xyz');
-- Returns: SessionID, UserID, Username, RoleName, ExpiresAt, IsActive
```

#### InvalidateSession
```sql
CALL InvalidateSession('secure-token-xyz');
```

#### CheckUserPermission
```sql
CALL CheckUserPermission(1, 'ViewAdminDashboard');
-- Returns: HasPermission (1 or 0)
```

#### GetUserPermissions
```sql
CALL GetUserPermissions(1);
-- Returns: All permissions for user
```

#### AssignRoleToUser
```sql
CALL AssignRoleToUser(1, 'Admin');
```

---

## Security Features

### 🔐 Defense in Depth

**Layer 1: Input Validation** (Activity 1)
- All inputs validated before processing
- SQL injection prevention via parameterized queries

**Layer 2: Password Security**
- Argon2id hashing algorithm
- Unique salts for each password
- Password strength validation
- Common password rejection

**Layer 3: Authentication Security**
- Constant-time password comparison (timing attack prevention)
- Secure random token generation (32 bytes)
- Account lockout after 5 failed attempts
- Session expiration (24 hours)
- Failed login tracking

**Layer 4: Authorization Security**
- Role-based access control
- Permission-based access control
- Declarative authorization attributes
- Admin-only role assignment

**Layer 5: Audit Logging** (Activity 1)
- All authentication attempts logged
- Authorization failures logged
- Session creation/invalidation logged

### 🛡️ Attack Prevention

**SQL Injection**: Parameterized queries throughout
**Timing Attacks**: Constant-time password comparison
**Brute Force**: Account lockout mechanism
**Session Hijacking**: Secure token generation, IP tracking
**Privilege Escalation**: Role-based permission checks
**Rainbow Tables**: Unique salts per password

---

## Usage Examples

### Example 1: User Registration and Login
```csharp
using SafeVault.Services;
using SafeVault.Security;

// Initialize services
var authService = new AuthenticationService(connectionString);

// Register new user
try
{
    int userId = authService.RegisterUser(
        "jane.smith",
        "jane@example.com",
        "Secure P@ssw0rd123!"
    );
    
    Console.WriteLine($"User registered successfully! User ID: {userId}");
}
catch (InvalidOperationException ex)
{
    Console.WriteLine($"Registration failed: {ex.Message}");
}

// Login
try
{
    var user = authService.Login(
        "jane.smith",
        "SecureP@ssw0rd123!",
        Request.UserHostAddress
    );
    
    // Store session token in cookie/session
    Response.Cookies.Add(new HttpCookie("SessionToken", user.SessionToken));
    
    Console.WriteLine($"Login successful! Welcome, {user.Username}");
}
catch (UnauthorizedAccessException ex)
{
    Console.WriteLine($"Login failed: {ex.Message}");
}
```

### Example 2: Protecting Admin Dashboard
```csharp
using SafeVault.Services;

public class AdminDashboardController
{
    private readonly AuthenticationService _authService;
    private readonly AuthorizationService _authzService;
    
    public AdminDashboardController(string connectionString)
    {
        _authService = new AuthenticationService(connectionString);
        _authzService = new AuthorizationService(connectionString);
    }
    
    public ActionResult Index()
    {
        // Get session token from cookie
        var sessionToken = Request.Cookies["SessionToken"]?.Value;
        
        if (string.IsNullOrEmpty(sessionToken))
        {
            return RedirectToAction("Login");
        }
        
        // Validate session
        var user = _authService.ValidateSession(sessionToken);
        if (user == null)
        {
            return RedirectToAction("Login");
        }
        
        // Check permission
        try
        {
            _authzService.RequirePermission(user.UserId, SystemPermissions.ViewAdminDashboard);
        }
        catch (UnauthorizedAccessException)
        {
            return new HttpStatusCodeResult(403, "Access Denied");
        }
        
        // User is authenticated and authorized
        return View();
    }
}
```

### Example 3: Role-Based Features
```csharp
public void DisplayUserMenu(int userId)
{
    var authzService = new AuthorizationService(connectionString);
    
    Console.WriteLine("Available Actions:");
    
    // Everyone can view their own profile
    if (authzService.HasPermission(userId, SystemPermissions.ViewOwnProfile))
    {
        Console.WriteLine("- View Profile");
    }
    
    // Only users with permission can manage users
    if (authzService.HasPermission(userId, SystemPermissions.ManageUsers))
    {
        Console.WriteLine("- Manage Users");
    }
    
    // Only admins can view system logs
    if (authzService.HasRole(userId, SystemRoles.Admin))
    {
        Console.WriteLine("- View System Logs");
        Console.WriteLine("- System Configuration");
    }
    
    // Only moderators can moderate content
    if (authzService.HasPermission(userId, SystemPermissions.ModerateContent))
    {
        Console.WriteLine("- Moderate Content");
    }
}
```

---

## Testing

### Test Coverage

**Password Hashing Tests** (10 tests)
- ✅ Hash generation and verification
- ✅ Unique salts for same password
- ✅ Correct password verification
- ✅ Incorrect password rejection
- ✅ Tampered hash rejection
- ✅ Weak password rejection
- ✅ Strong password acceptance
- ✅ Password strength calculation
- ✅ Performance benchmarking

**Authentication Tests** (8 tests)
- ✅ User registration validation
- ✅ Weak password rejection
- ✅ Invalid input rejection
- ✅ Login with valid credentials
- ✅ Login with invalid credentials
- ✅ SQL injection prevention
- ✅ Account lockout mechanism
- ✅ Session management

**Authorization Tests** (8 tests)
- ✅ Admin permissions verification
- ✅ Role checking
- ✅ Permission denial enforcement
- ✅ Role denial enforcement
- ✅ System roles definition
- ✅ System permissions definition
- ✅ Role assignment
- ✅ Permission hierarchy

**Integration Tests** (2 tests)
- ✅ Complete authentication flow
- ✅ Complete authorization flow

### Running Tests
```powershell
# Run all Activity 2 tests
dotnet test --filter "TestCategory=Authentication|TestCategory=Authorization"

# Run only security tests
dotnet test --filter "TestCategory=Security"

# Run only RBAC tests
dotnet test --filter "TestCategory=RBAC"

# Run integration tests
dotnet test --filter "TestCategory=Integration"
```

---

## Best Practices

### ✅ DO

1. **Always validate inputs** before authentication/authorization checks
2. **Use parameterized queries** for all database operations
3. **Hash passwords** using Argon2id or bcrypt (never store plain text)
4. **Implement account lockout** to prevent brute force attacks
5. **Use secure random tokens** for sessions (32+ bytes)
6. **Check both authentication AND authorization** for protected resources
7. **Log all authentication/authorization events** for audit trail
8. **Expire sessions** after reasonable timeout (24 hours or less)
9. **Validate session tokens** on every request
10. **Use HTTPS** for all authentication/authorization endpoints

### ❌ DON'T

1. **Never store passwords in plain text** or reversible encryption
2. **Never use simple hashing** (MD5, SHA1) for passwords
3. **Never skip input validation** before authentication
4. **Never trust client-side validation** alone
5. **Never expose detailed error messages** about authentication failures
6. **Never allow unlimited login attempts** without lockout
7. **Never hardcode credentials** in source code
8. **Never log sensitive data** (passwords, session tokens)
9. **Never reuse session tokens** after logout
10. **Never implement custom crypto** - use established libraries

### 🔒 Security Checklist

- [x] Passwords hashed with Argon2id
- [x] Unique salts per password
- [x] Password strength validation
- [x] Input validation on all fields
- [x] Parameterized queries (SQL injection prevention)
- [x] Constant-time password comparison
- [x] Secure session token generation
- [x] Session expiration implemented
- [x] Account lockout after failed attempts
- [x] Role-based access control
- [x] Permission-based access control
- [x] Audit logging enabled
- [x] Failed login tracking
- [x] IP address tracking
- [x] User agent tracking

---

## Integration with Activity 1

Activity 2 builds upon Activity 1's foundation:

**Reused from Activity 1:**
- `InputValidator` class for all input validation
- Parameterized query pattern for SQL injection prevention
- `UserService` class for database operations
- Audit logging infrastructure
- Database connection management

**New in Activity 2:**
- Password hashing service
- Authentication service
- Authorization service
- RBAC database schema
- Session management
- Account lockout mechanism

**Example Integration:**
```csharp
// Activity 1: Input validation
InputValidator.ValidateUsername(username);  // Step 1
InputValidator.ValidateEmail(email);        // Step 2

// Activity 2: Authentication
var (hash, salt) = PasswordHashingService.HashPassword(password);  // Step 3
authService.RegisterUser(username, email, password);               // Step 4

// Activity 2: Authorization
authzService.RequirePermission(userId, "ManageUsers");  // Step 5
```

---

## Next Steps (Activity 3)

Potential enhancements for future activities:
- Multi-factor authentication (MFA)
- OAuth/OpenID Connect integration
- Fine-grained permission system
- API token authentication
- Password reset functionality
- Email verification
- Social login integration
- Session management dashboard
- Advanced audit reporting

---

## Quick Reference

### Key Classes
- `PasswordHashingService` - Password hashing and verification
- `AuthenticationService` - Registration, login, sessions
- `AuthorizationService` - RBAC, permission checking

### Key Constants
- `SystemRoles` - Admin, User, Guest, Moderator
- `SystemPermissions` - 14 system permissions

### Key Methods
```csharp
// Password Hashing
PasswordHashingService.HashPassword(password)
PasswordHashingService.VerifyPassword(password, hash, salt)
PasswordHashingService.ValidatePasswordStrength(password)

// Authentication
authService.RegisterUser(username, email, password, role)
authService.Login(username, password, ipAddress)
authService.ValidateSession(token)
authService.Logout(token)
authService.ChangePassword(userId, oldPassword, newPassword)

// Authorization
authzService.HasPermission(userId, permission)
authzService.HasRole(userId, role)
authzService.RequirePermission(userId, permission)
authzService.RequireRole(userId, role)
authzService.AssignRole(adminUserId, targetUserId, roleName)
authzService.GetUserPermissions(userId)
```

---

**Document Version**: 1.0  
**Activity**: 2 of 3  
**Last Updated**: 2024  
**Status**: Complete ✅
