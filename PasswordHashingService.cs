using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace SafeVault.Security
{
    /// <summary>
    /// Secure password hashing service using Argon2id (OWASP recommended algorithm)
    /// Argon2id is the winner of the Password Hashing Competition and is resistant to:
    /// - GPU attacks
    /// - Side-channel attacks
    /// - Brute force attacks
    /// </summary>
    public class PasswordHashingService
    {
        // Argon2id parameters (OWASP recommended values)
        private const int SaltSize = 16; // 128 bits
        private const int HashSize = 32; // 256 bits
        private const int Iterations = 3; // Number of iterations
        private const int MemorySize = 65536; // 64 MB
        private const int DegreeOfParallelism = 4; // Number of threads

        /// <summary>
        /// Hashes a password using Argon2id with secure parameters
        /// </summary>
        /// <param name="password">The plain-text password to hash</param>
        /// <returns>A tuple containing the hash and salt (both base64 encoded)</returns>
        public static (string hash, string salt) HashPassword(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                throw new ArgumentException("Password cannot be empty.", nameof(password));
            }

            // Validate password strength before hashing
            ValidatePasswordStrength(password);

            // Generate a cryptographically secure random salt
            byte[] salt = GenerateSalt();

            // Hash the password using Argon2id
            byte[] hash = HashPasswordWithSalt(password, salt);

            // Return base64-encoded hash and salt for database storage
            return (Convert.ToBase64String(hash), Convert.ToBase64String(salt));
        }

        /// <summary>
        /// Verifies a password against a stored hash and salt
        /// </summary>
        /// <param name="password">The plain-text password to verify</param>
        /// <param name="storedHash">The stored hash (base64 encoded)</param>
        /// <param name="storedSalt">The stored salt (base64 encoded)</param>
        /// <returns>True if the password matches, false otherwise</returns>
        public static bool VerifyPassword(string password, string storedHash, string storedSalt)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                return false;
            }

            if (string.IsNullOrWhiteSpace(storedHash) || string.IsNullOrWhiteSpace(storedSalt))
            {
                return false;
            }

            try
            {
                // Decode the stored salt
                byte[] salt = Convert.FromBase64String(storedSalt);

                // Hash the provided password with the stored salt
                byte[] hashToVerify = HashPasswordWithSalt(password, salt);

                // Decode the stored hash
                byte[] storedHashBytes = Convert.FromBase64String(storedHash);

                // Use constant-time comparison to prevent timing attacks
                return CryptographicOperations.FixedTimeEquals(hashToVerify, storedHashBytes);
            }
            catch (FormatException)
            {
                // Invalid base64 encoding
                return false;
            }
        }

        /// <summary>
        /// Generates a cryptographically secure random salt
        /// </summary>
        private static byte[] GenerateSalt()
        {
            byte[] salt = new byte[SaltSize];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(salt);
            }
            return salt;
        }

        /// <summary>
        /// Hashes a password with Argon2id using the provided salt
        /// </summary>
        private static byte[] HashPasswordWithSalt(string password, byte[] salt)
        {
            using (var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password)))
            {
                argon2.Salt = salt;
                argon2.DegreeOfParallelism = DegreeOfParallelism;
                argon2.MemorySize = MemorySize;
                argon2.Iterations = Iterations;

                return argon2.GetBytes(HashSize);
            }
        }

        /// <summary>
        /// Validates password strength according to security best practices
        /// </summary>
        /// <param name="password">The password to validate</param>
        /// <exception cref="ArgumentException">Thrown when password doesn't meet requirements</exception>
        public static void ValidatePasswordStrength(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                throw new ArgumentException("Password cannot be empty.", nameof(password));
            }

            // Minimum length: 8 characters (OWASP recommendation: 8-64)
            if (password.Length < 8)
            {
                throw new ArgumentException("Password must be at least 8 characters long.", nameof(password));
            }

            // Maximum length: 128 characters (prevent DOS attacks)
            if (password.Length > 128)
            {
                throw new ArgumentException("Password must not exceed 128 characters.", nameof(password));
            }

            // Check for at least one uppercase letter
            if (!password.Any(char.IsUpper))
            {
                throw new ArgumentException("Password must contain at least one uppercase letter.", nameof(password));
            }

            // Check for at least one lowercase letter
            if (!password.Any(char.IsLower))
            {
                throw new ArgumentException("Password must contain at least one lowercase letter.", nameof(password));
            }

            // Check for at least one digit
            if (!password.Any(char.IsDigit))
            {
                throw new ArgumentException("Password must contain at least one digit.", nameof(password));
            }

            // Check for at least one special character
            if (!password.Any(c => !char.IsLetterOrDigit(c)))
            {
                throw new ArgumentException("Password must contain at least one special character.", nameof(password));
            }

            // Check for common weak passwords
            if (IsCommonPassword(password))
            {
                throw new ArgumentException("This password is too common. Please choose a stronger password.", nameof(password));
            }
        }

        /// <summary>
        /// Checks if a password is in the list of commonly used weak passwords
        /// </summary>
        private static bool IsCommonPassword(string password)
        {
            // Top weak passwords to reject
            var commonPasswords = new[]
            {
                "password", "Password1", "Password123", "12345678", "qwerty",
                "admin123", "letmein", "welcome", "password1", "abc123",
                "Admin123", "Welcome1", "Passw0rd", "P@ssw0rd", "P@ssword1"
            };

            return commonPasswords.Any(weak => 
                password.Equals(weak, StringComparison.OrdinalIgnoreCase));
        }


        /// <summary>
        /// Calculates the strength score of a password (0-5)
        /// </summary>
        /// <param name="password">The password to evaluate</param>
        /// <returns>Strength score: 0 = Very Weak, 5 = Very Strong</returns>
        public static int CalculatePasswordStrength(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                return 0;
            }

            int score = 0;

            // Length points
            if (password.Length >= 8) score++;
            if (password.Length >= 12) score++;
            if (password.Length >= 16) score++;

            // Character variety points
            if (password.Any(char.IsUpper) && password.Any(char.IsLower)) score++;
            if (password.Any(char.IsDigit)) score++;
            if (password.Any(c => !char.IsLetterOrDigit(c))) score++;

            // Penalty for common passwords
            if (IsCommonPassword(password)) score = Math.Max(0, score - 2);

            return Math.Min(5, score);
        }
    }
}
