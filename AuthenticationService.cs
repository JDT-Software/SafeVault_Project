using System;
using System.Data;
using System.Data.SqlClient;
using SafeVault.Security;

namespace SafeVault.Services
{
    /// <summary>
    /// Authentication service handling user registration, login, and session management
    /// Implements secure password hashing and account lockout mechanisms
    /// </summary>
    public class AuthenticationService
    {
        private readonly string _connectionString;
        private const int MaxFailedLoginAttempts = 5;
        private const int AccountLockoutMinutes = 30;

        public AuthenticationService(string connectionString)
        {
            _connectionString = connectionString ?? throw new ArgumentNullException(nameof(connectionString));
        }

        /// <summary>
        /// Registers a new user with secure password hashing
        /// </summary>
        /// <param name="username">Username (validated)</param>
        /// <param name="email">Email address (validated)</param>
        /// <param name="password">Plain-text password (will be hashed)</param>
        /// <param name="role">Optional role assignment (defaults to "User")</param>
        /// <returns>New user ID</returns>
        public int RegisterUser(string username, string email, string password, string role = "User")
        {
            try
            {
                // Step 1: Validate inputs using existing InputValidator
                string validatedUsername = InputValidator.ValidateUsername(username);
                string validatedEmail = InputValidator.ValidateEmail(email);

                // Step 2: Validate password strength and hash it
                PasswordHashingService.ValidatePasswordStrength(password);
                var (passwordHash, salt) = PasswordHashingService.HashPassword(password);

                // Step 3: Register user with hashed password
                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    connection.Open();

                    // Check if username or email already exists
                    if (UserExists(connection, validatedUsername, validatedEmail))
                    {
                        throw new InvalidOperationException("Username or email already exists.");
                    }

                    // Insert user with role
                    using (SqlCommand cmd = new SqlCommand("RegisterUserWithRole", connection))
                    {
                        cmd.CommandType = CommandType.StoredProcedure;

                        cmd.Parameters.AddWithValue("@p_Username", validatedUsername);
                        cmd.Parameters.AddWithValue("@p_Email", validatedEmail);
                        cmd.Parameters.AddWithValue("@p_PasswordHash", passwordHash);
                        cmd.Parameters.AddWithValue("@p_Salt", salt);
                        cmd.Parameters.AddWithValue("@p_RoleName", role);

                        object result = cmd.ExecuteScalar();
                        int userId = Convert.ToInt32(result);

                        // Log successful registration
                        LogAuthEvent(connection, userId, "User Registered", true);

                        return userId;
                    }
                }
            }
            catch (ArgumentException ex)
            {
                // Validation failed
                throw new InvalidOperationException($"Registration failed: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// Authenticates a user with username and password
        /// </summary>
        /// <param name="username">Username</param>
        /// <param name="password">Plain-text password</param>
        /// <param name="ipAddress">Client IP address for audit logging</param>
        /// <returns>Authenticated user information</returns>
        public AuthenticatedUser Login(string username, string password, string ipAddress = null)
        {
            try
            {
                // Validate username format
                string validatedUsername = InputValidator.ValidateUsername(username);

                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    connection.Open();

                    // Get user information
                    using (SqlCommand cmd = new SqlCommand("GetUserForAuthentication", connection))
                    {
                        cmd.CommandType = CommandType.StoredProcedure;
                        cmd.Parameters.AddWithValue("@p_Username", validatedUsername);

                        using (SqlDataReader reader = cmd.ExecuteReader())
                        {
                            if (!reader.Read())
                            {
                                // User not found - log failed attempt with generic message
                                LogAuthEvent(connection, null, $"Login Failed - User Not Found: {validatedUsername}", 
                                    false, ipAddress);
                                throw new UnauthorizedAccessException("Invalid username or password.");
                            }

                            // Read user data
                            int userId = reader.GetInt32(reader.GetOrdinal("UserID"));
                            string storedHash = reader.GetString(reader.GetOrdinal("PasswordHash"));
                            string storedSalt = reader.GetString(reader.GetOrdinal("Salt"));
                            bool isActive = reader.GetBoolean(reader.GetOrdinal("IsActive"));
                            int failedAttempts = reader.GetInt32(reader.GetOrdinal("FailedLoginAttempts"));
                            DateTime? lockedUntil = reader.IsDBNull(reader.GetOrdinal("LockedUntil")) 
                                ? (DateTime?)null 
                                : reader.GetDateTime(reader.GetOrdinal("LockedUntil"));
                            string roleName = reader.GetString(reader.GetOrdinal("RoleName"));
                            string email = reader.GetString(reader.GetOrdinal("Email"));

                            reader.Close();

                            // Check if account is active
                            if (!isActive)
                            {
                                LogAuthEvent(connection, userId, "Login Failed - Account Inactive", 
                                    false, ipAddress);
                                throw new UnauthorizedAccessException("Account is inactive.");
                            }

                            // Check if account is locked
                            if (lockedUntil.HasValue && lockedUntil.Value > DateTime.UtcNow)
                            {
                                LogAuthEvent(connection, userId, "Login Failed - Account Locked", 
                                    false, ipAddress);
                                throw new UnauthorizedAccessException(
                                    $"Account is locked until {lockedUntil.Value:yyyy-MM-dd HH:mm:ss} UTC.");
                            }

                            // Verify password using constant-time comparison
                            bool passwordValid = PasswordHashingService.VerifyPassword(
                                password, storedHash, storedSalt);

                            if (!passwordValid)
                            {
                                // Increment failed login attempts
                                IncrementFailedLoginAttempts(connection, userId);

                                int newFailedCount = failedAttempts + 1;
                                if (newFailedCount >= MaxFailedLoginAttempts)
                                {
                                    // Lock account
                                    LockAccount(connection, userId, AccountLockoutMinutes);
                                    LogAuthEvent(connection, userId, 
                                        $"Account Locked - {MaxFailedLoginAttempts} Failed Attempts", 
                                        false, ipAddress);
                                    throw new UnauthorizedAccessException(
                                        $"Account locked due to {MaxFailedLoginAttempts} failed login attempts.");
                                }

                                LogAuthEvent(connection, userId, 
                                    $"Login Failed - Invalid Password (Attempt {newFailedCount})", 
                                    false, ipAddress);
                                throw new UnauthorizedAccessException("Invalid username or password.");
                            }

                            // Successful login - reset failed attempts
                            ResetFailedLoginAttempts(connection, userId);

                            // Create session
                            string sessionToken = CreateSession(connection, userId);

                            // Log successful login
                            LogAuthEvent(connection, userId, "Login Successful", true, ipAddress);

                            // Return authenticated user
                            return new AuthenticatedUser
                            {
                                UserID = userId,
                                Username = validatedUsername,
                                Email = email,
                                Role = roleName,
                                SessionToken = sessionToken,
                                LoginTime = DateTime.UtcNow
                            };
                        }
                    }
                }
            }
            catch (ArgumentException ex)
            {
                throw new UnauthorizedAccessException("Invalid username format.", ex);
            }
        }

        /// <summary>
        /// Logs out a user by invalidating their session
        /// </summary>
        public void Logout(string sessionToken)
        {
            if (string.IsNullOrWhiteSpace(sessionToken))
            {
                return;
            }

            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                using (SqlCommand cmd = new SqlCommand("InvalidateSession", connection))
                {
                    cmd.CommandType = CommandType.StoredProcedure;
                    cmd.Parameters.AddWithValue("@p_SessionToken", sessionToken);
                    cmd.ExecuteNonQuery();
                }

                // Get user ID from session for logging
                int? userId = GetUserIdFromSession(connection, sessionToken);
                if (userId.HasValue)
                {
                    LogAuthEvent(connection, userId.Value, "User Logged Out", true);
                }
            }
        }

        /// <summary>
        /// Validates a session token and returns the associated user
        /// </summary>
        public AuthenticatedUser ValidateSession(string sessionToken)
        {
            if (string.IsNullOrWhiteSpace(sessionToken))
            {
                throw new UnauthorizedAccessException("Session token is required.");
            }

            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                using (SqlCommand cmd = new SqlCommand("ValidateSession", connection))
                {
                    cmd.CommandType = CommandType.StoredProcedure;
                    cmd.Parameters.AddWithValue("@p_SessionToken", sessionToken);

                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        if (!reader.Read())
                        {
                            throw new UnauthorizedAccessException("Invalid or expired session.");
                        }

                        return new AuthenticatedUser
                        {
                            UserID = reader.GetInt32(reader.GetOrdinal("UserID")),
                            Username = reader.GetString(reader.GetOrdinal("Username")),
                            Email = reader.GetString(reader.GetOrdinal("Email")),
                            Role = reader.GetString(reader.GetOrdinal("RoleName")),
                            SessionToken = sessionToken,
                            LoginTime = reader.GetDateTime(reader.GetOrdinal("CreatedAt"))
                        };
                    }
                }
            }
        }

        /// <summary>
        /// Changes a user's password with verification
        /// </summary>
        public void ChangePassword(int userId, string currentPassword, string newPassword)
        {
            // Validate new password strength
            PasswordHashingService.ValidatePasswordStrength(newPassword);

            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                // Get current password hash and salt
                string currentHash, currentSalt;
                using (SqlCommand cmd = new SqlCommand(
                    "SELECT PasswordHash, Salt FROM Users WHERE UserID = @UserID", connection))
                {
                    cmd.Parameters.AddWithValue("@UserID", userId);
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        if (!reader.Read())
                        {
                            throw new InvalidOperationException("User not found.");
                        }
                        currentHash = reader.GetString(0);
                        currentSalt = reader.GetString(1);
                    }
                }

                // Verify current password
                if (!PasswordHashingService.VerifyPassword(currentPassword, currentHash, currentSalt))
                {
                    LogAuthEvent(connection, userId, "Password Change Failed - Invalid Current Password", false);
                    throw new UnauthorizedAccessException("Current password is incorrect.");
                }

                // Hash new password
                var (newHash, newSalt) = PasswordHashingService.HashPassword(newPassword);

                // Update password
                using (SqlCommand cmd = new SqlCommand(
                    "UPDATE Users SET PasswordHash = @Hash, Salt = @Salt, UpdatedAt = @Now WHERE UserID = @UserID",
                    connection))
                {
                    cmd.Parameters.AddWithValue("@Hash", newHash);
                    cmd.Parameters.AddWithValue("@Salt", newSalt);
                    cmd.Parameters.AddWithValue("@Now", DateTime.UtcNow);
                    cmd.Parameters.AddWithValue("@UserID", userId);
                    cmd.ExecuteNonQuery();
                }

                // Invalidate all sessions for this user (force re-login)
                InvalidateAllUserSessions(connection, userId);

                LogAuthEvent(connection, userId, "Password Changed Successfully", true);
            }
        }

        #region Private Helper Methods

        private bool UserExists(SqlConnection connection, string username, string email)
        {
            using (SqlCommand cmd = new SqlCommand(
                "SELECT COUNT(*) FROM Users WHERE Username = @Username OR Email = @Email", connection))
            {
                cmd.Parameters.AddWithValue("@Username", username);
                cmd.Parameters.AddWithValue("@Email", email);
                int count = (int)cmd.ExecuteScalar();
                return count > 0;
            }
        }

        private void IncrementFailedLoginAttempts(SqlConnection connection, int userId)
        {
            using (SqlCommand cmd = new SqlCommand(
                "UPDATE Users SET FailedLoginAttempts = FailedLoginAttempts + 1 WHERE UserID = @UserID",
                connection))
            {
                cmd.Parameters.AddWithValue("@UserID", userId);
                cmd.ExecuteNonQuery();
            }
        }

        private void ResetFailedLoginAttempts(SqlConnection connection, int userId)
        {
            using (SqlCommand cmd = new SqlCommand(
                "UPDATE Users SET FailedLoginAttempts = 0, LastLoginAt = @Now, LockedUntil = NULL WHERE UserID = @UserID",
                connection))
            {
                cmd.Parameters.AddWithValue("@UserID", userId);
                cmd.Parameters.AddWithValue("@Now", DateTime.UtcNow);
                cmd.ExecuteNonQuery();
            }
        }

        private void LockAccount(SqlConnection connection, int userId, int lockoutMinutes)
        {
            using (SqlCommand cmd = new SqlCommand(
                "UPDATE Users SET LockedUntil = @LockedUntil WHERE UserID = @UserID", connection))
            {
                cmd.Parameters.AddWithValue("@UserID", userId);
                cmd.Parameters.AddWithValue("@LockedUntil", DateTime.UtcNow.AddMinutes(lockoutMinutes));
                cmd.ExecuteNonQuery();
            }
        }

        private string CreateSession(SqlConnection connection, int userId)
        {
            // Generate cryptographically secure session token
            string sessionToken = GenerateSecureToken();

            using (SqlCommand cmd = new SqlCommand("CreateSession", connection))
            {
                cmd.CommandType = CommandType.StoredProcedure;
                cmd.Parameters.AddWithValue("@p_UserID", userId);
                cmd.Parameters.AddWithValue("@p_SessionToken", sessionToken);
                cmd.Parameters.AddWithValue("@p_ExpiresAt", DateTime.UtcNow.AddHours(24));
                cmd.ExecuteNonQuery();
            }

            return sessionToken;
        }

        private string GenerateSecureToken()
        {
            byte[] tokenBytes = new byte[32];
            using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create())
            {
                rng.GetBytes(tokenBytes);
            }
            return Convert.ToBase64String(tokenBytes);
        }

        private int? GetUserIdFromSession(SqlConnection connection, string sessionToken)
        {
            using (SqlCommand cmd = new SqlCommand(
                "SELECT UserID FROM Sessions WHERE SessionToken = @Token", connection))
            {
                cmd.Parameters.AddWithValue("@Token", sessionToken);
                object result = cmd.ExecuteScalar();
                return result != null ? (int?)Convert.ToInt32(result) : null;
            }
        }

        private void InvalidateAllUserSessions(SqlConnection connection, int userId)
        {
            using (SqlCommand cmd = new SqlCommand(
                "UPDATE Sessions SET IsActive = 0 WHERE UserID = @UserID", connection))
            {
                cmd.Parameters.AddWithValue("@UserID", userId);
                cmd.ExecuteNonQuery();
            }
        }

        private void LogAuthEvent(SqlConnection connection, int? userId, string action, 
            bool success, string ipAddress = null)
        {
            using (SqlCommand cmd = new SqlCommand(
                @"INSERT INTO AuditLog (UserID, Action, IPAddress, Success, Timestamp) 
                  VALUES (@UserID, @Action, @IPAddress, @Success, @Timestamp)", connection))
            {
                cmd.Parameters.AddWithValue("@UserID", (object)userId ?? DBNull.Value);
                cmd.Parameters.AddWithValue("@Action", action);
                cmd.Parameters.AddWithValue("@IPAddress", (object)ipAddress ?? DBNull.Value);
                cmd.Parameters.AddWithValue("@Success", success);
                cmd.Parameters.AddWithValue("@Timestamp", DateTime.UtcNow);
                cmd.ExecuteNonQuery();
            }
        }

        #endregion
    }

    /// <summary>
    /// Represents an authenticated user with session information
    /// </summary>
    public class AuthenticatedUser
    {
        public int UserID { get; set; }
        public string Username { get; set; }
        public string Email { get; set; }
        public string Role { get; set; }
        public string SessionToken { get; set; }
        public DateTime LoginTime { get; set; }
    }
}
