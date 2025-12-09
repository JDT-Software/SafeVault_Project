using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SafeVault.Security;

namespace SafeVault.Tests
{
    /// <summary>
    /// Comprehensive security tests for InputValidator
    /// Tests SQL injection, XSS, and other attack vectors
    /// </summary>
    [TestClass]
    public class InputValidatorTests
    {
        #region SQL Injection Tests

        [TestClass]
        public class SqlInjectionTests
        {
            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("SQL Injection")]
            public void ValidateUsername_SqlInjection_BasicOrAttack_ShouldFail()
            {
                // Arrange - Classic SQL injection attempt
                string maliciousInput = "admin' OR '1'='1";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername(maliciousInput);
                }, "Should reject SQL injection with OR clause");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("SQL Injection")]
            public void ValidateUsername_SqlInjection_UnionSelect_ShouldFail()
            {
                // Arrange - UNION-based SQL injection
                string maliciousInput = "admin' UNION SELECT * FROM Users--";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername(maliciousInput);
                }, "Should reject UNION SELECT injection");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("SQL Injection")]
            public void ValidateUsername_SqlInjection_CommentAttack_ShouldFail()
            {
                // Arrange - SQL comment injection
                string maliciousInput = "admin'--";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername(maliciousInput);
                }, "Should reject SQL comment injection");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("SQL Injection")]
            public void ValidateUsername_SqlInjection_DropTable_ShouldFail()
            {
                // Arrange - DROP TABLE attack
                string maliciousInput = "admin'; DROP TABLE Users--";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername(maliciousInput);
                }, "Should reject DROP TABLE injection");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("SQL Injection")]
            public void ValidateEmail_SqlInjection_BasicAttack_ShouldFail()
            {
                // Arrange
                string maliciousInput = "admin@test.com' OR '1'='1";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateEmail(maliciousInput);
                }, "Should reject SQL injection in email");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("SQL Injection")]
            public void ValidateSearchQuery_SqlInjection_MultipleAttacks_ShouldFail()
            {
                // Arrange - Multiple SQL injection patterns
                string[] maliciousInputs = new[]
                {
                    "'; DELETE FROM Users WHERE '1'='1",
                    "1' AND 1=1--",
                    "' OR EXISTS(SELECT * FROM Users)--",
                    "admin' UNION ALL SELECT NULL,NULL,NULL--",
                    "1'; EXEC xp_cmdshell('dir'); --",
                    "1' AND SLEEP(5)--"
                };

                // Act & Assert
                foreach (var input in maliciousInputs)
                {
                    Assert.ThrowsException<ArgumentException>(() =>
                    {
                        InputValidator.ValidateSearchQuery(input);
                    }, $"Should reject SQL injection: {input}");
                }
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("SQL Injection")]
            public void IsSafeFromSqlInjection_VariousAttacks_ShouldDetect()
            {
                // Arrange - Various SQL injection patterns
                string[] sqlInjections = new[]
                {
                    "SELECT * FROM Users",
                    "INSERT INTO Users VALUES",
                    "UPDATE Users SET password",
                    "DELETE FROM Users",
                    "DROP TABLE Users",
                    "CREATE TABLE temp",
                    "EXEC sp_executesql",
                    "1=1",
                    "1=0",
                    "' OR '1'='1",
                    "admin'--",
                    "UNION SELECT password",
                    "; DELETE FROM",
                    "xp_cmdshell"
                };

                // Act & Assert
                foreach (var injection in sqlInjections)
                {
                    bool isSafe = InputValidator.IsSafeFromSqlInjection(injection);
                    Assert.IsFalse(isSafe, $"Should detect SQL injection: {injection}");
                }
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("SQL Injection")]
            public void IsSafeFromSqlInjection_LegitimateInput_ShouldPass()
            {
                // Arrange - Legitimate inputs
                string[] legitimateInputs = new[]
                {
                    "john_doe",
                    "user123",
                    "test-user",
                    "john.doe@example.com",
                    "Search for products"
                };

                // Act & Assert
                foreach (var input in legitimateInputs)
                {
                    bool isSafe = InputValidator.IsSafeFromSqlInjection(input);
                    Assert.IsTrue(isSafe, $"Should accept legitimate input: {input}");
                }
            }
        }

        #endregion

        #region XSS (Cross-Site Scripting) Tests

        [TestClass]
        public class XssAttackTests
        {
            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("XSS")]
            public void ValidateUsername_XssAttack_ScriptTag_ShouldFail()
            {
                // Arrange - Basic XSS with script tag
                string maliciousInput = "<script>alert('XSS')</script>";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername(maliciousInput);
                }, "Should reject script tag injection");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("XSS")]
            public void ValidateUsername_XssAttack_EmbeddedScript_ShouldFail()
            {
                // Arrange - XSS with embedded JavaScript
                string maliciousInput = "user<script>alert(document.cookie)</script>";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername(maliciousInput);
                }, "Should reject embedded script");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("XSS")]
            public void SanitizeHtmlInput_XssAttack_ScriptTag_ShouldEncode()
            {
                // Arrange
                string maliciousInput = "<script>alert('XSS')</script>";

                // Act
                string sanitized = InputValidator.SanitizeHtmlInput(maliciousInput);

                // Assert
                Assert.IsFalse(sanitized.Contains("<script>"), "Should not contain unencoded script tag");
                Assert.IsTrue(sanitized.Contains("&lt;script&gt;"), "Should contain HTML-encoded script tag");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("XSS")]
            public void SanitizeHtmlInput_XssAttack_EventHandlers_ShouldEncode()
            {
                // Arrange - XSS via event handlers
                string[] maliciousInputs = new[]
                {
                    "<img src=x onerror='alert(1)'>",
                    "<body onload='alert(1)'>",
                    "<div onclick='alert(1)'>Click</div>",
                    "<input onmouseover='alert(1)'>",
                    "<svg onload='alert(1)'>"
                };

                // Act & Assert
                foreach (var input in maliciousInputs)
                {
                    string sanitized = InputValidator.SanitizeHtmlInput(input);
                    Assert.IsFalse(sanitized.Contains("onerror="), $"Should encode: {input}");
                    Assert.IsFalse(sanitized.Contains("onload="), $"Should encode: {input}");
                    Assert.IsFalse(sanitized.Contains("onclick="), $"Should encode: {input}");
                }
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("XSS")]
            public void ValidateSearchQuery_XssAttack_MultipleVectors_ShouldFail()
            {
                // Arrange - Various XSS attack vectors
                string[] xssAttacks = new[]
                {
                    "<script>alert('XSS')</script>",
                    "javascript:alert('XSS')",
                    "<img src=x onerror=alert('XSS')>",
                    "<iframe src='javascript:alert(1)'></iframe>",
                    "<svg onload=alert('XSS')>",
                    "eval(String.fromCharCode(88,83,83))",
                    "expression(alert('XSS'))",
                    "vbscript:msgbox('XSS')",
                    "<body onload=alert('XSS')>",
                    "data:text/html,<script>alert('XSS')</script>"
                };

                // Act & Assert
                foreach (var xss in xssAttacks)
                {
                    Assert.ThrowsException<ArgumentException>(() =>
                    {
                        InputValidator.ValidateSearchQuery(xss);
                    }, $"Should reject XSS attack: {xss}");
                }
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("XSS")]
            public void ValidateEmail_XssAttack_ShouldFail()
            {
                // Arrange - XSS in email field
                string[] maliciousEmails = new[]
                {
                    "<script>@example.com",
                    "user@example.com<script>alert(1)</script>",
                    "javascript:alert(1)@example.com",
                    "user+<img src=x onerror=alert(1)>@example.com"
                };

                // Act & Assert
                foreach (var email in maliciousEmails)
                {
                    Assert.ThrowsException<ArgumentException>(() =>
                    {
                        InputValidator.ValidateEmail(email);
                    }, $"Should reject XSS in email: {email}");
                }
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("XSS")]
            public void SanitizeHtmlInput_LegitimateHtml_ShouldEncodeAll()
            {
                // Arrange - Legitimate HTML that should still be encoded
                string input = "<b>Bold Text</b> & <i>Italic</i>";

                // Act
                string sanitized = InputValidator.SanitizeHtmlInput(input);

                // Assert
                Assert.IsTrue(sanitized.Contains("&lt;b&gt;"), "Should encode opening tags");
                Assert.IsTrue(sanitized.Contains("&lt;/b&gt;"), "Should encode closing tags");
                Assert.IsTrue(sanitized.Contains("&amp;"), "Should encode ampersand");
            }
        }

        #endregion

        #region Valid Input Tests

        [TestClass]
        public class ValidInputTests
        {
            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateUsername_ValidInputs_ShouldPass()
            {
                // Arrange - Valid usernames
                string[] validUsernames = new[]
                {
                    "john_doe",
                    "user123",
                    "test-user",
                    "JohnDoe",
                    "user_123-test",
                    "a1b2c3",
                    "valid_user"
                };

                // Act & Assert
                foreach (var username in validUsernames)
                {
                    string result = InputValidator.ValidateUsername(username);
                    Assert.AreEqual(username, result, $"Should accept valid username: {username}");
                }
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateEmail_ValidInputs_ShouldPass()
            {
                // Arrange - Valid emails
                string[] validEmails = new[]
                {
                    "user@example.com",
                    "john.doe@test.org",
                    "admin+tag@company.co.uk",
                    "test_user@domain.net",
                    "user123@test-domain.com"
                };

                // Act & Assert
                foreach (var email in validEmails)
                {
                    string result = InputValidator.ValidateEmail(email);
                    Assert.IsNotNull(result, $"Should accept valid email: {email}");
                }
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidatePhoneNumber_ValidInputs_ShouldPass()
            {
                // Arrange - Valid phone numbers
                string[] validPhones = new[]
                {
                    "1234567890",
                    "(555) 123-4567",
                    "+1-555-123-4567",
                    "555.123.4567",
                    "+44 20 7123 4567"
                };

                // Act & Assert
                foreach (var phone in validPhones)
                {
                    string result = InputValidator.ValidatePhoneNumber(phone);
                    Assert.IsNotNull(result, $"Should accept valid phone: {phone}");
                }
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateNumericInput_ValidInputs_ShouldPass()
            {
                // Arrange & Act
                decimal result1 = InputValidator.ValidateNumericInput("123.45");
                decimal result2 = InputValidator.ValidateNumericInput("100", 0, 200);
                decimal result3 = InputValidator.ValidateNumericInput("50.5", 50, 100);

                // Assert
                Assert.AreEqual(123.45m, result1);
                Assert.AreEqual(100m, result2);
                Assert.AreEqual(50.5m, result3);
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateUrl_ValidInputs_ShouldPass()
            {
                // Arrange - Valid URLs
                string[] validUrls = new[]
                {
                    "https://www.example.com",
                    "http://test.org/path/to/page",
                    "https://subdomain.example.com:8080/path?query=value",
                    "http://example.com/page.html#section"
                };

                // Act & Assert
                foreach (var url in validUrls)
                {
                    string result = InputValidator.ValidateUrl(url);
                    Assert.IsNotNull(result, $"Should accept valid URL: {url}");
                }
            }
        }

        #endregion

        #region Boundary and Edge Case Tests

        [TestClass]
        public class BoundaryTests
        {
            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateUsername_TooShort_ShouldFail()
            {
                // Arrange
                string shortUsername = "ab";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername(shortUsername);
                }, "Should reject username shorter than 3 characters");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateUsername_TooLong_ShouldFail()
            {
                // Arrange
                string longUsername = new string('a', 51);

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername(longUsername);
                }, "Should reject username longer than 50 characters");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateUsername_EmptyOrNull_ShouldFail()
            {
                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername(null);
                }, "Should reject null username");

                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername("");
                }, "Should reject empty username");

                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername("   ");
                }, "Should reject whitespace-only username");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateEmail_TooLong_ShouldFail()
            {
                // Arrange
                string longEmail = new string('a', 90) + "@test.com";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateEmail(longEmail);
                }, "Should reject email longer than 100 characters");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateSearchQuery_TooLong_ShouldFail()
            {
                // Arrange
                string longQuery = new string('a', 201);

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateSearchQuery(longQuery);
                }, "Should reject search query longer than 200 characters");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateNumericInput_OutOfRange_ShouldFail()
            {
                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateNumericInput("50", 100, 200);
                }, "Should reject value below minimum");

                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateNumericInput("250", 100, 200);
                }, "Should reject value above maximum");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidateUrl_InvalidScheme_ShouldFail()
            {
                // Arrange - Non-HTTP/HTTPS schemes
                string[] invalidUrls = new[]
                {
                    "ftp://example.com",
                    "file:///c:/windows/system32",
                    "javascript:alert(1)",
                    "data:text/html,<script>alert(1)</script>"
                };

                // Act & Assert
                foreach (var url in invalidUrls)
                {
                    Assert.ThrowsException<ArgumentException>(() =>
                    {
                        InputValidator.ValidateUrl(url);
                    }, $"Should reject URL with invalid scheme: {url}");
                }
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidatePhoneNumber_TooFewDigits_ShouldFail()
            {
                // Arrange
                string shortPhone = "123456";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidatePhoneNumber(shortPhone);
                }, "Should reject phone with fewer than 7 digits");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Validation")]
            public void ValidatePhoneNumber_InvalidCharacters_ShouldFail()
            {
                // Arrange
                string invalidPhone = "555-1234abc";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidatePhoneNumber(invalidPhone);
                }, "Should reject phone with invalid characters");
            }
        }

        #endregion

        #region Special Attack Vectors

        [TestClass]
        public class SpecialAttackTests
        {
            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Advanced")]
            public void ValidateUsername_NullByteInjection_ShouldFail()
            {
                // Arrange - Null byte injection
                string maliciousInput = "admin\0";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUsername(maliciousInput);
                }, "Should reject null byte injection");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Advanced")]
            public void ValidateUsername_UnicodeBypass_ShouldFail()
            {
                // Arrange - Unicode characters that might bypass filters
                string[] unicodeAttacks = new[]
                {
                    "admin\u0027",  // Unicode apostrophe
                    "user\u003C",   // Unicode less-than
                    "test\u003E"    // Unicode greater-than
                };

                // Act & Assert
                foreach (var input in unicodeAttacks)
                {
                    Assert.ThrowsException<ArgumentException>(() =>
                    {
                        InputValidator.ValidateUsername(input);
                    }, $"Should reject unicode bypass: {input}");
                }
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Advanced")]
            public void RemoveDangerousCharacters_SqlPatterns_ShouldRemove()
            {
                // Arrange
                string input = "SELECT * FROM Users WHERE name='admin'--test";

                // Act
                string sanitized = InputValidator.RemoveDangerousCharacters(input);

                // Assert
                Assert.IsFalse(sanitized.Contains("--"), "Should remove SQL comment");
                Assert.IsFalse(sanitized.Contains("SELECT", StringComparison.OrdinalIgnoreCase), 
                    "Should remove SELECT keyword");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Advanced")]
            public void ValidateUrl_DomainWhitelist_ShouldEnforce()
            {
                // Arrange
                string[] allowedDomains = new[] { "example.com", "trusted.org" };
                string validUrl = "https://example.com/page";
                string invalidUrl = "https://malicious.com/page";

                // Act
                string result = InputValidator.ValidateUrl(validUrl, allowedDomains);

                // Assert
                Assert.IsNotNull(result, "Should accept whitelisted domain");
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateUrl(invalidUrl, allowedDomains);
                }, "Should reject non-whitelisted domain");
            }

            [TestMethod]
            [TestCategory("Security")]
            [TestCategory("Advanced")]
            public void ValidateAndSanitize_ComprehensiveSecurity_ShouldEnforce()
            {
                // Arrange - Input with multiple attack vectors
                string maliciousInput = "<script>alert('XSS')</script>' OR '1'='1";

                // Act & Assert
                Assert.ThrowsException<ArgumentException>(() =>
                {
                    InputValidator.ValidateAndSanitize(maliciousInput);
                }, "Should reject input with multiple attack vectors");
            }
        }

        #endregion
    }
}
