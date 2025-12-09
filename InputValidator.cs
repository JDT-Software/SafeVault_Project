using System;
using System.Text;
using System.Text.RegularExpressions;
using System.Web;
using System.Linq;

namespace SafeVault.Security
{
    /// <summary>
    /// Provides secure input validation and sanitization to prevent XSS and injection attacks
    /// </summary>
    public static class InputValidator
    {
        // Whitelist pattern for username: only alphanumeric, underscore, and hyphen
        private static readonly Regex UsernamePattern = new Regex(@"^[a-zA-Z0-9_-]{3,50}$", RegexOptions.Compiled);
        
        // Email validation pattern (RFC 5322 simplified)
        private static readonly Regex EmailPattern = new Regex(
            @"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", 
            RegexOptions.Compiled | RegexOptions.IgnoreCase);
        
        // Dangerous characters and patterns that could indicate XSS or injection attempts
        private static readonly string[] DangerousPatterns = new[]
        {
            "<script", "</script>", "javascript:", "onerror=", "onload=",
            "onclick=", "onmouseover=", "<iframe", "</iframe>",
            "eval(", "expression(", "vbscript:", "data:text/html"
        };

        /// <summary>
        /// Validates and sanitizes username input
        /// </summary>
        /// <param name="username">The username to validate</param>
        /// <returns>Sanitized username</returns>
        /// <exception cref="ArgumentException">Thrown when username is invalid</exception>
        public static string ValidateUsername(string username)
        {
            if (string.IsNullOrWhiteSpace(username))
            {
                throw new ArgumentException("Username cannot be empty.", nameof(username));
            }

            // Trim whitespace
            username = username.Trim();

            // Check length constraints
            if (username.Length < 3 || username.Length > 50)
            {
                throw new ArgumentException("Username must be between 3 and 50 characters.", nameof(username));
            }

            // Validate against whitelist pattern
            if (!UsernamePattern.IsMatch(username))
            {
                throw new ArgumentException(
                    "Username can only contain letters, numbers, underscores, and hyphens.", 
                    nameof(username));
            }

            // Additional check for dangerous patterns
            if (ContainsDangerousPatterns(username))
            {
                throw new ArgumentException("Username contains potentially malicious content.", nameof(username));
            }

            return username;
        }

        /// <summary>
        /// Validates and sanitizes email input
        /// </summary>
        /// <param name="email">The email to validate</param>
        /// <returns>Sanitized email</returns>
        /// <exception cref="ArgumentException">Thrown when email is invalid</exception>
        public static string ValidateEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
            {
                throw new ArgumentException("Email cannot be empty.", nameof(email));
            }

            // Trim and convert to lowercase
            email = email.Trim().ToLowerInvariant();

            // Check length constraint
            if (email.Length > 100)
            {
                throw new ArgumentException("Email must not exceed 100 characters.", nameof(email));
            }

            // Validate against email pattern
            if (!EmailPattern.IsMatch(email))
            {
                throw new ArgumentException("Invalid email format.", nameof(email));
            }

            // Check for dangerous patterns
            if (ContainsDangerousPatterns(email))
            {
                throw new ArgumentException("Email contains potentially malicious content.", nameof(email));
            }

            return email;
        }

        /// <summary>
        /// Sanitizes general text input by encoding HTML entities
        /// This prevents XSS attacks by ensuring scripts cannot be executed
        /// </summary>
        /// <param name="input">The input to sanitize</param>
        /// <returns>HTML-encoded string</returns>
        public static string SanitizeHtmlInput(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            // HTML encode to prevent XSS
            return HttpUtility.HtmlEncode(input);
        }

        /// <summary>
        /// Removes potentially dangerous characters and patterns
        /// Use this as an additional layer of defense
        /// </summary>
        /// <param name="input">The input to sanitize</param>
        /// <returns>Sanitized string</returns>
        public static string RemoveDangerousCharacters(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            // Remove null bytes
            input = input.Replace("\0", string.Empty);

            // Remove common SQL injection patterns
            var sqlPatterns = new[] { "--", "/*", "*/", "xp_", "sp_", "exec", "execute" };
            foreach (var pattern in sqlPatterns)
            {
                input = input.Replace(pattern, string.Empty, StringComparison.OrdinalIgnoreCase);
            }

            return input;
        }

        /// <summary>
        /// Validates input against a whitelist of allowed characters
        /// </summary>
        /// <param name="input">The input to validate</param>
        /// <param name="allowedCharacters">String containing allowed characters</param>
        /// <returns>True if input only contains allowed characters</returns>
        public static bool IsWhitelisted(string input, string allowedCharacters)
        {
            if (string.IsNullOrEmpty(input))
            {
                return false;
            }

            return input.All(c => allowedCharacters.Contains(c));
        }

        /// <summary>
        /// Checks if input contains dangerous patterns that might indicate XSS or injection attacks
        /// </summary>
        /// <param name="input">The input to check</param>
        /// <returns>True if dangerous patterns are found</returns>
        private static bool ContainsDangerousPatterns(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return false;
            }

            return DangerousPatterns.Any(pattern => 
                input.IndexOf(pattern, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        /// <summary>
        /// Validates that a string doesn't contain SQL injection attempts
        /// </summary>
        /// <param name="input">The input to validate</param>
        /// <returns>True if input appears safe from SQL injection</returns>
        public static bool IsSafeFromSqlInjection(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return true;
            }

            // Check for common SQL injection patterns
            var sqlInjectionPatterns = new[]
            {
                @"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|EXECUTE)\b)",
                @"(--|\;|\/\*|\*\/|xp_|sp_)",
                @"(\bOR\b.*=.*)",
                @"(\bAND\b.*=.*)",
                @"('|\"")(.*)(OR|AND)(.*)('|\"")",
                @"(UNION.*SELECT)",
                @"(1=1|1=0)"
            };

            foreach (var pattern in sqlInjectionPatterns)
            {
                if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// Comprehensive validation that combines multiple security checks
        /// </summary>
        /// <param name="input">The input to validate</param>
        /// <param name="maxLength">Maximum allowed length</param>
        /// <returns>Validated and sanitized input</returns>
        /// <exception cref="ArgumentException">Thrown when validation fails</exception>
        public static string ValidateAndSanitize(string input, int maxLength = 1000)
        {
            if (string.IsNullOrWhiteSpace(input))
            {
                throw new ArgumentException("Input cannot be empty.", nameof(input));
            }

            input = input.Trim();

            if (input.Length > maxLength)
            {
                throw new ArgumentException($"Input exceeds maximum length of {maxLength} characters.", nameof(input));
            }

            if (!IsSafeFromSqlInjection(input))
            {
                throw new ArgumentException("Input contains potentially malicious SQL patterns.", nameof(input));
            }

            if (ContainsDangerousPatterns(input))
            {
                throw new ArgumentException("Input contains potentially dangerous patterns.", nameof(input));
            }

            return SanitizeHtmlInput(input);
        }

        /// <summary>
        /// Validates phone number input - allows only digits, spaces, hyphens, parentheses, and plus sign
        /// </summary>
        /// <param name="phoneNumber">The phone number to validate</param>
        /// <returns>Sanitized phone number</returns>
        /// <exception cref="ArgumentException">Thrown when phone number is invalid</exception>
        public static string ValidatePhoneNumber(string phoneNumber)
        {
            if (string.IsNullOrWhiteSpace(phoneNumber))
            {
                throw new ArgumentException("Phone number cannot be empty.", nameof(phoneNumber));
            }

            phoneNumber = phoneNumber.Trim();

            // Allow only digits, spaces, hyphens, parentheses, and plus sign
            var phonePattern = new Regex(@"^[\d\s\-\(\)\+]+$");
            if (!phonePattern.IsMatch(phoneNumber))
            {
                throw new ArgumentException(
                    "Phone number can only contain digits, spaces, hyphens, parentheses, and plus sign.", 
                    nameof(phoneNumber));
            }

            // Extract only digits for length validation
            var digitsOnly = new string(phoneNumber.Where(char.IsDigit).ToArray());
            if (digitsOnly.Length < 7 || digitsOnly.Length > 15)
            {
                throw new ArgumentException(
                    "Phone number must contain between 7 and 15 digits.", 
                    nameof(phoneNumber));
            }

            return phoneNumber;
        }

        /// <summary>
        /// Validates search query input to prevent injection while allowing reasonable search terms
        /// </summary>
        /// <param name="searchQuery">The search query to validate</param>
        /// <returns>Sanitized search query</returns>
        /// <exception cref="ArgumentException">Thrown when search query is invalid</exception>
        public static string ValidateSearchQuery(string searchQuery)
        {
            if (string.IsNullOrWhiteSpace(searchQuery))
            {
                throw new ArgumentException("Search query cannot be empty.", nameof(searchQuery));
            }

            searchQuery = searchQuery.Trim();

            if (searchQuery.Length > 200)
            {
                throw new ArgumentException("Search query must not exceed 200 characters.", nameof(searchQuery));
            }

            // Check for SQL injection patterns
            if (!IsSafeFromSqlInjection(searchQuery))
            {
                throw new ArgumentException("Search query contains invalid characters.", nameof(searchQuery));
            }

            // Check for XSS patterns
            if (ContainsDangerousPatterns(searchQuery))
            {
                throw new ArgumentException("Search query contains potentially malicious content.", nameof(searchQuery));
            }

            return SanitizeHtmlInput(searchQuery);
        }

        /// <summary>
        /// Validates numeric input to ensure it's a valid number within optional range
        /// </summary>
        /// <param name="input">The input to validate</param>
        /// <param name="min">Minimum allowed value (optional)</param>
        /// <param name="max">Maximum allowed value (optional)</param>
        /// <returns>Validated numeric value</returns>
        /// <exception cref="ArgumentException">Thrown when input is not a valid number</exception>
        public static decimal ValidateNumericInput(string input, decimal? min = null, decimal? max = null)
        {
            if (string.IsNullOrWhiteSpace(input))
            {
                throw new ArgumentException("Numeric input cannot be empty.", nameof(input));
            }

            if (!decimal.TryParse(input.Trim(), out decimal value))
            {
                throw new ArgumentException("Input must be a valid numeric value.", nameof(input));
            }

            if (min.HasValue && value < min.Value)
            {
                throw new ArgumentException($"Value must be at least {min.Value}.", nameof(input));
            }

            if (max.HasValue && value > max.Value)
            {
                throw new ArgumentException($"Value must not exceed {max.Value}.", nameof(input));
            }

            return value;
        }

        /// <summary>
        /// Validates URL input to prevent malicious redirects
        /// </summary>
        /// <param name="url">The URL to validate</param>
        /// <param name="allowedDomains">Optional list of allowed domains</param>
        /// <returns>Validated URL</returns>
        /// <exception cref="ArgumentException">Thrown when URL is invalid</exception>
        public static string ValidateUrl(string url, string[] allowedDomains = null)
        {
            if (string.IsNullOrWhiteSpace(url))
            {
                throw new ArgumentException("URL cannot be empty.", nameof(url));
            }

            url = url.Trim();

            // Try to parse as URI
            if (!Uri.TryCreate(url, UriKind.Absolute, out Uri validatedUri))
            {
                throw new ArgumentException("Invalid URL format.", nameof(url));
            }

            // Only allow HTTP and HTTPS schemes
            if (validatedUri.Scheme != Uri.UriSchemeHttp && validatedUri.Scheme != Uri.UriSchemeHttps)
            {
                throw new ArgumentException("Only HTTP and HTTPS protocols are allowed.", nameof(url));
            }

            // Check for dangerous patterns in URL
            if (ContainsDangerousPatterns(url))
            {
                throw new ArgumentException("URL contains potentially malicious content.", nameof(url));
            }

            // If domain whitelist provided, validate against it
            if (allowedDomains != null && allowedDomains.Length > 0)
            {
                bool domainAllowed = allowedDomains.Any(domain => 
                    validatedUri.Host.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
                    validatedUri.Host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase));

                if (!domainAllowed)
                {
                    throw new ArgumentException("URL domain is not in the allowed list.", nameof(url));
                }
            }

            return validatedUri.ToString();
        }
    }
}
