using System;
using System.Collections.Generic;
using System.Data;
using System.Data.SqlClient;
using System.Linq;

namespace SafeVault.Security
{
    /// <summary>
    /// Role-Based Access Control (RBAC) service
    /// Manages roles, permissions, and authorization checks
    /// </summary>
    public class AuthorizationService
    {
        private readonly string _connectionString;

        public AuthorizationService(string connectionString)
        {
            _connectionString = connectionString ?? throw new ArgumentNullException(nameof(connectionString));
        }

        /// <summary>
        /// Checks if a user has a specific permission
        /// </summary>
        /// <param name="userId">User ID to check</param>
        /// <param name="permissionName">Permission name (e.g., "ViewAdminDashboard")</param>
        /// <returns>True if user has the permission</returns>
        public bool HasPermission(int userId, string permissionName)
        {
            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                using (SqlCommand cmd = new SqlCommand("CheckUserPermission", connection))
                {
                    cmd.CommandType = CommandType.StoredProcedure;
                    cmd.Parameters.AddWithValue("@p_UserID", userId);
                    cmd.Parameters.AddWithValue("@p_PermissionName", permissionName);

                    object result = cmd.ExecuteScalar();
                    return result != null && Convert.ToInt32(result) > 0;
                }
            }
        }

        /// <summary>
        /// Checks if a user has a specific role
        /// </summary>
        /// <param name="userId">User ID to check</param>
        /// <param name="roleName">Role name (e.g., "Admin")</param>
        /// <returns>True if user has the role</returns>
        public bool HasRole(int userId, string roleName)
        {
            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                using (SqlCommand cmd = new SqlCommand(
                    @"SELECT COUNT(*) FROM Users u 
                      JOIN Roles r ON u.RoleID = r.RoleID 
                      WHERE u.UserID = @UserID AND r.RoleName = @RoleName", 
                    connection))
                {
                    cmd.Parameters.AddWithValue("@UserID", userId);
                    cmd.Parameters.AddWithValue("@RoleName", roleName);

                    int count = (int)cmd.ExecuteScalar();
                    return count > 0;
                }
            }
        }

        /// <summary>
        /// Checks if a user has any of the specified roles
        /// </summary>
        public bool HasAnyRole(int userId, params string[] roles)
        {
            return roles.Any(role => HasRole(userId, role));
        }

        /// <summary>
        /// Gets all permissions for a user (through their role)
        /// </summary>
        public List<string> GetUserPermissions(int userId)
        {
            var permissions = new List<string>();

            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                using (SqlCommand cmd = new SqlCommand("GetUserPermissions", connection))
                {
                    cmd.CommandType = CommandType.StoredProcedure;
                    cmd.Parameters.AddWithValue("@p_UserID", userId);

                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            permissions.Add(reader.GetString(reader.GetOrdinal("PermissionName")));
                        }
                    }
                }
            }

            return permissions;
        }

        /// <summary>
        /// Gets the role of a user
        /// </summary>
        public string GetUserRole(int userId)
        {
            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                using (SqlCommand cmd = new SqlCommand(
                    @"SELECT r.RoleName FROM Users u 
                      JOIN Roles r ON u.RoleID = r.RoleID 
                      WHERE u.UserID = @UserID", 
                    connection))
                {
                    cmd.Parameters.AddWithValue("@UserID", userId);
                    object result = cmd.ExecuteScalar();
                    return result?.ToString();
                }
            }
        }

        /// <summary>
        /// Assigns a role to a user (Admin only operation)
        /// </summary>
        public void AssignRole(int userId, string roleName, int adminUserId)
        {
            // Verify admin has permission to assign roles
            if (!HasPermission(adminUserId, "ManageUsers"))
            {
                throw new UnauthorizedAccessException("You don't have permission to assign roles.");
            }

            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                using (SqlCommand cmd = new SqlCommand("AssignRoleToUser", connection))
                {
                    cmd.CommandType = CommandType.StoredProcedure;
                    cmd.Parameters.AddWithValue("@p_UserID", userId);
                    cmd.Parameters.AddWithValue("@p_RoleName", roleName);
                    cmd.ExecuteNonQuery();
                }

                // Log the role assignment
                LogAuthorizationEvent(connection, adminUserId, 
                    $"Assigned role '{roleName}' to user {userId}", true);
            }
        }

        /// <summary>
        /// Requires specific permission or throws UnauthorizedAccessException
        /// </summary>
        public void RequirePermission(int userId, string permissionName)
        {
            if (!HasPermission(userId, permissionName))
            {
                throw new UnauthorizedAccessException(
                    $"Access denied. Required permission: {permissionName}");
            }
        }

        /// <summary>
        /// Requires specific role or throws UnauthorizedAccessException
        /// </summary>
        public void RequireRole(int userId, string roleName)
        {
            if (!HasRole(userId, roleName))
            {
                throw new UnauthorizedAccessException(
                    $"Access denied. Required role: {roleName}");
            }
        }

        /// <summary>
        /// Requires any of the specified roles
        /// </summary>
        public void RequireAnyRole(int userId, params string[] roles)
        {
            if (!HasAnyRole(userId, roles))
            {
                throw new UnauthorizedAccessException(
                    $"Access denied. Required roles: {string.Join(", ", roles)}");
            }
        }

        /// <summary>
        /// Gets all available roles in the system
        /// </summary>
        public List<Role> GetAllRoles()
        {
            var roles = new List<Role>();

            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                using (SqlCommand cmd = new SqlCommand(
                    "SELECT RoleID, RoleName, Description FROM Roles ORDER BY RoleName", 
                    connection))
                {
                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            roles.Add(new Role
                            {
                                RoleID = reader.GetInt32(0),
                                RoleName = reader.GetString(1),
                                Description = reader.IsDBNull(2) ? null : reader.GetString(2)
                            });
                        }
                    }
                }
            }

            return roles;
        }

        /// <summary>
        /// Gets all permissions for a specific role
        /// </summary>
        public List<Permission> GetRolePermissions(string roleName)
        {
            var permissions = new List<Permission>();

            using (SqlConnection connection = new SqlConnection(_connectionString))
            {
                connection.Open();

                using (SqlCommand cmd = new SqlCommand("GetRolePermissions", connection))
                {
                    cmd.CommandType = CommandType.StoredProcedure;
                    cmd.Parameters.AddWithValue("@p_RoleName", roleName);

                    using (SqlDataReader reader = cmd.ExecuteReader())
                    {
                        while (reader.Read())
                        {
                            permissions.Add(new Permission
                            {
                                PermissionID = reader.GetInt32(reader.GetOrdinal("PermissionID")),
                                PermissionName = reader.GetString(reader.GetOrdinal("PermissionName")),
                                Description = reader.IsDBNull(reader.GetOrdinal("Description")) 
                                    ? null 
                                    : reader.GetString(reader.GetOrdinal("Description"))
                            });
                        }
                    }
                }
            }

            return permissions;
        }

        private void LogAuthorizationEvent(SqlConnection connection, int userId, 
            string action, bool success)
        {
            using (SqlCommand cmd = new SqlCommand(
                @"INSERT INTO AuditLog (UserID, Action, Success, Timestamp) 
                  VALUES (@UserID, @Action, @Success, @Timestamp)", connection))
            {
                cmd.Parameters.AddWithValue("@UserID", userId);
                cmd.Parameters.AddWithValue("@Action", action);
                cmd.Parameters.AddWithValue("@Success", success);
                cmd.Parameters.AddWithValue("@Timestamp", DateTime.UtcNow);
                cmd.ExecuteNonQuery();
            }
        }
    }

    /// <summary>
    /// Represents a role in the system
    /// </summary>
    public class Role
    {
        public int RoleID { get; set; }
        public string RoleName { get; set; }
        public string Description { get; set; }
    }

    /// <summary>
    /// Represents a permission in the system
    /// </summary>
    public class Permission
    {
        public int PermissionID { get; set; }
        public string PermissionName { get; set; }
        public string Description { get; set; }
    }

    /// <summary>
    /// Predefined system roles
    /// </summary>
    public static class SystemRoles
    {
        public const string Admin = "Admin";
        public const string User = "User";
        public const string Guest = "Guest";
        public const string Moderator = "Moderator";
    }

    /// <summary>
    /// Predefined system permissions
    /// </summary>
    public static class SystemPermissions
    {
        // Admin permissions
        public const string ViewAdminDashboard = "ViewAdminDashboard";
        public const string ManageUsers = "ManageUsers";
        public const string ManageRoles = "ManageRoles";
        public const string ViewAuditLogs = "ViewAuditLogs";
        public const string DeleteUsers = "DeleteUsers";
        public const string ManageSystem = "ManageSystem";

        // User permissions
        public const string ViewOwnProfile = "ViewOwnProfile";
        public const string EditOwnProfile = "EditOwnProfile";
        public const string ViewFinancialRecords = "ViewFinancialRecords";
        public const string CreateFinancialRecords = "CreateFinancialRecords";
        public const string EditFinancialRecords = "EditFinancialRecords";
        public const string DeleteFinancialRecords = "DeleteFinancialRecords";

        // Moderator permissions
        public const string ViewAllProfiles = "ViewAllProfiles";
        public const string ModerateContent = "ModerateContent";
    }

    /// <summary>
    /// Authorization attribute for decorating methods that require specific permissions
    /// </summary>
    [AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = true)]
    public class RequirePermissionAttribute : Attribute
    {
        public string Permission { get; }

        public RequirePermissionAttribute(string permission)
        {
            Permission = permission;
        }
    }

    /// <summary>
    /// Authorization attribute for decorating methods that require specific roles
    /// </summary>
    [AttributeUsage(AttributeTargets.Method | AttributeTargets.Class, AllowMultiple = true)]
    public class RequireRoleAttribute : Attribute
    {
        public string[] Roles { get; }

        public RequireRoleAttribute(params string[] roles)
        {
            Roles = roles;
        }
    }
}
