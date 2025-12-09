using System;
using System.Data;
using System.Data.SqlClient;
using SafeVault.Security;

namespace SafeVault.Services
{
    /// <summary>
    /// Service class demonstrating secure input validation and parameterized database queries
    /// </summary>
    public class UserService
    {
        private readonly string _connectionString;

        public UserService(string connectionString)
        {
            _connectionString = connectionString ?? throw new ArgumentNullException(nameof(connectionString));
        }

        /// <summary>
        /// Example: Register a new user with secure input validation and parameterized query
        /// </summary>
        public int RegisterUser(string username, string email, string passwordHash, string salt)
        {
            try
            {
                // STEP 1: Validate and sanitize inputs using InputValidator
                string validatedUsername = InputValidator.ValidateUsername(username);
                string validatedEmail = InputValidator.ValidateEmail(email);

                // STEP 2: Use parameterized stored procedure call
                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    connection.Open();

                    using (SqlCommand cmd = new SqlCommand("InsertUser", connection))
                    {
                        cmd.CommandType = CommandType.StoredProcedure;

                        // Add parameters - this prevents SQL injection
                        cmd.Parameters.AddWithValue("@p_Username", validatedUsername);
                        cmd.Parameters.AddWithValue("@p_Email", validatedEmail);
                        cmd.Parameters.AddWithValue("@p_PasswordHash", passwordHash);
                        cmd.Parameters.AddWithValue("@p_Salt", salt);

                        // Execute and return the new UserID
                        object result = cmd.ExecuteScalar();
                        return Convert.ToInt32(result);
                    }
                }
            }
            catch (ArgumentException ex)
            {
                // Handle validation errors
                throw new InvalidOperationException($"Validation failed: {ex.Message}", ex);
            }
            catch (SqlException ex)
            {
                // Handle database errors
                throw new InvalidOperationException($"Database error: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// Example: Authenticate user with parameterized query
        /// </summary>
        public UserInfo AuthenticateUser(string username, string passwordHash)
        {
            try
            {
                // STEP 1: Validate username input
                string validatedUsername = InputValidator.ValidateUsername(username);

                // STEP 2: Use parameterized stored procedure
                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    connection.Open();

                    using (SqlCommand cmd = new SqlCommand("AuthenticateUser", connection))
                    {
                        cmd.CommandType = CommandType.StoredProcedure;

                        // Parameterized - SAFE from SQL injection
                        cmd.Parameters.AddWithValue("@p_Username", validatedUsername);
                        cmd.Parameters.AddWithValue("@p_PasswordHash", passwordHash);

                        using (SqlDataReader reader = cmd.ExecuteReader())
                        {
                            if (reader.Read())
                            {
                                return new UserInfo
                                {
                                    UserID = reader.GetInt32(reader.GetOrdinal("UserID")),
                                    Username = reader.GetString(reader.GetOrdinal("Username")),
                                    Email = reader.GetString(reader.GetOrdinal("Email")),
                                    IsActive = reader.GetBoolean(reader.GetOrdinal("IsActive"))
                                };
                            }
                            return null; // Authentication failed
                        }
                    }
                }
            }
            catch (ArgumentException ex)
            {
                throw new InvalidOperationException($"Validation failed: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// Example: Search users by email with secure input handling
        /// </summary>
        public System.Collections.Generic.List<UserInfo> SearchUsersByEmail(string emailPattern)
        {
            var users = new System.Collections.Generic.List<UserInfo>();

            try
            {
                // STEP 1: Validate search query
                string validatedPattern = InputValidator.ValidateSearchQuery(emailPattern);

                // STEP 2: Use parameterized query
                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    connection.Open();

                    using (SqlCommand cmd = new SqlCommand("SearchUsersByEmail", connection))
                    {
                        cmd.CommandType = CommandType.StoredProcedure;

                        // Parameter prevents injection even with LIKE clause
                        cmd.Parameters.AddWithValue("@p_EmailPattern", validatedPattern);

                        using (SqlDataReader reader = cmd.ExecuteReader())
                        {
                            while (reader.Read())
                            {
                                users.Add(new UserInfo
                                {
                                    UserID = reader.GetInt32(reader.GetOrdinal("UserID")),
                                    Username = reader.GetString(reader.GetOrdinal("Username")),
                                    Email = reader.GetString(reader.GetOrdinal("Email")),
                                    CreatedAt = reader.GetDateTime(reader.GetOrdinal("CreatedAt"))
                                });
                            }
                        }
                    }
                }
                return users;
            }
            catch (ArgumentException ex)
            {
                throw new InvalidOperationException($"Validation failed: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// Example: Update user email with validation and parameterized query
        /// </summary>
        public void UpdateUserEmail(int userId, string newEmail)
        {
            try
            {
                // STEP 1: Validate email
                string validatedEmail = InputValidator.ValidateEmail(newEmail);

                // STEP 2: Use parameterized update
                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    connection.Open();

                    using (SqlCommand cmd = new SqlCommand("UpdateUserEmail", connection))
                    {
                        cmd.CommandType = CommandType.StoredProcedure;

                        // Both parameters are safe from injection
                        cmd.Parameters.AddWithValue("@p_UserID", userId);
                        cmd.Parameters.AddWithValue("@p_NewEmail", validatedEmail);

                        cmd.ExecuteNonQuery();
                    }
                }
            }
            catch (ArgumentException ex)
            {
                throw new InvalidOperationException($"Validation failed: {ex.Message}", ex);
            }
        }

        /// <summary>
        /// Example: Using inline SQL with parameters (alternative to stored procedures)
        /// </summary>
        public UserInfo GetUserById(int userId)
        {
            // Even with inline SQL, always use parameters
            string query = @"SELECT UserID, Username, Email, IsActive, CreatedAt 
                            FROM Users 
                            WHERE UserID = @UserID AND IsActive = @IsActive";

            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                using (SqlCommand cmd = new SqlCommand(query, connection))
                {
                    // Parameterized - SAFE
                    cmd.Parameters.AddWithValue("@UserID", userId);
                    cmd.Parameters.AddWithValue("@IsActive", true);

                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        if (reader.Read())
                        {
                            return new UserInfo
                            {
                                UserID = reader.GetInt32(reader.GetOrdinal("UserID")),
                                Username = reader.GetString(reader.GetOrdinal("Username")),
                                Email = reader.GetString(reader.GetOrdinal("Email")),
                                IsActive = reader.GetBoolean(reader.GetOrdinal("IsActive")),
                                CreatedAt = reader.GetDateTime(reader.GetOrdinal("CreatedAt"))
                            };
                        }
                        return null;
                    }
                }
            }
        }

        /// <summary>
        /// Example: Log audit event with all parameterized inputs
        /// </summary>
        public void LogAuditEvent(int? userId, string action, string ipAddress, string userAgent, bool success, string errorMessage = null)
        {
            try
            {
                // Validate string inputs
                string validatedAction = InputValidator.ValidateAndSanitize(action, 100);
                string validatedUserAgent = string.IsNullOrEmpty(userAgent) 
                    ? null 
                    : InputValidator.ValidateAndSanitize(userAgent, 500);

                using (SqlConnection connection = new SqlConnection(_connectionString))
                {
                    connection.Open();

                    using (SqlCommand cmd = new SqlCommand("LogAuditEvent", connection))
                    {
                        cmd.CommandType = CommandType.StoredProcedure;

                        // All parameters prevent injection
                        cmd.Parameters.AddWithValue("@p_UserID", (object)userId ?? DBNull.Value);
                        cmd.Parameters.AddWithValue("@p_Action", validatedAction);
                        cmd.Parameters.AddWithValue("@p_IPAddress", ipAddress ?? (object)DBNull.Value);
                        cmd.Parameters.AddWithValue("@p_UserAgent", validatedUserAgent ?? (object)DBNull.Value);
                        cmd.Parameters.AddWithValue("@p_Success", success);
                        cmd.Parameters.AddWithValue("@p_ErrorMessage", errorMessage ?? (object)DBNull.Value);

                        cmd.ExecuteNonQuery();
                    }
                }
            }
            catch (Exception ex)
            {
                // Log to file or other system if database logging fails
                System.Diagnostics.Debug.WriteLine($"Failed to log audit event: {ex.Message}");
            }
        }

        /// <summary>
        /// WRONG EXAMPLE - DO NOT USE THIS APPROACH
        /// This demonstrates vulnerable code that's susceptible to SQL injection
        /// </summary>
        [Obsolete("This method is intentionally vulnerable and should NEVER be used", true)]
        public void VulnerableGetUser_NEVER_DO_THIS(string username)
        {
            // ❌ VULNERABLE: String concatenation creates SQL injection risk
            string vulnerableQuery = "SELECT * FROM Users WHERE Username = '" + username + "'";
            
            // If username = "admin' OR '1'='1", this becomes:
            // SELECT * FROM Users WHERE Username = 'admin' OR '1'='1'
            // This would return ALL users!
            
            // NEVER write queries like this!
        }
    }

    /// <summary>
    /// Data transfer object for user information
    /// </summary>
    public class UserInfo
    {
        public int UserID { get; set; }
        public string Username { get; set; }
        public string Email { get; set; }
        public bool IsActive { get; set; }
        public DateTime CreatedAt { get; set; }
    }
}
