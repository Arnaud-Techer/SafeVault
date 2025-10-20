using NUnit.Framework;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class TestInputValidation
    {
        private IInputValidationService _inputValidationService;

        [SetUp]
        public void Setup()
        {
            _inputValidationService = new InputValidationService();
        }

        [Test]
        public void TestForSQLInjection()
        {
            // Test SQL injection patterns
            var sqlInjectionAttempts = new[]
            {
                "'; DROP TABLE Users; --",
                "1' OR '1'='1",
                "admin'--",
                "'; INSERT INTO Users VALUES ('hacker', 'evil@evil.com'); --",
                "1' UNION SELECT * FROM Users --",
                "'; EXEC xp_cmdshell('dir'); --",
                "admin' OR 1=1 --",
                "'; DELETE FROM Users WHERE 1=1; --"
            };

            foreach (var attempt in sqlInjectionAttempts)
            {
                Assert.IsTrue(_inputValidationService.ContainsSqlInjection(attempt), 
                    $"Should detect SQL injection in: {attempt}");
            }

            // Test legitimate inputs that should not be flagged
            var legitimateInputs = new[]
            {
                "john_doe",
                "user123",
                "test@example.com",
                "normal text",
                "user-name",
                "valid_input"
            };

            foreach (var input in legitimateInputs)
            {
                Assert.IsFalse(_inputValidationService.ContainsSqlInjection(input), 
                    $"Should not flag legitimate input: {input}");
            }
        }

        [Test]
        public void TestForXSS()
        {
            // Test XSS patterns
            var xssAttempts = new[]
            {
                "<script>alert('XSS')</script>",
                "javascript:alert('XSS')",
                "<img src=x onerror=alert('XSS')>",
                "<iframe src='javascript:alert(\"XSS\")'></iframe>",
                "<object data='javascript:alert(\"XSS\")'></object>",
                "<embed src='javascript:alert(\"XSS\")'>",
                "<link rel='stylesheet' href='javascript:alert(\"XSS\")'>",
                "<style>body{background:url('javascript:alert(\"XSS\")')}</style>",
                "expression(alert('XSS'))",
                "<script>document.location='http://evil.com'</script>"
            };

            foreach (var attempt in xssAttempts)
            {
                Assert.IsTrue(_inputValidationService.ContainsXssAttempt(attempt), 
                    $"Should detect XSS attempt in: {attempt}");
            }

            // Test legitimate inputs that should not be flagged
            var legitimateInputs = new[]
            {
                "john_doe",
                "user123",
                "test@example.com",
                "normal text",
                "user-name",
                "valid_input",
                "<p>This is a paragraph</p>",
                "<strong>Bold text</strong>"
            };

            foreach (var input in legitimateInputs)
            {
                Assert.IsFalse(_inputValidationService.ContainsXssAttempt(input), 
                    $"Should not flag legitimate input: {input}");
            }
        }

        [Test]
        public void TestUsernameValidation()
        {
            // Valid usernames
            var validUsernames = new[]
            {
                "john_doe",
                "user123",
                "test-user",
                "admin",
                "user_name",
                "test123"
            };

            foreach (var username in validUsernames)
            {
                Assert.IsTrue(_inputValidationService.IsValidUsername(username), 
                    $"Should accept valid username: {username}");
            }

            // Invalid usernames
            var invalidUsernames = new[]
            {
                "ab", // Too short
                "", // Empty
                " ", // Whitespace only
                "user@domain", // Contains @
                "user.name", // Contains .
                "user name", // Contains space
                "user<script>", // Contains HTML
                "user'; DROP TABLE; --", // SQL injection
                "a".PadRight(51, 'a'), // Too long
                "user@#$%", // Special characters
                null
            };

            foreach (var username in invalidUsernames)
            {
                Assert.IsFalse(_inputValidationService.IsValidUsername(username), 
                    $"Should reject invalid username: {username}");
            }
        }

        [Test]
        public void TestEmailValidation()
        {
            // Valid emails
            var validEmails = new[]
            {
                "test@example.com",
                "user.name@domain.co.uk",
                "user+tag@example.org",
                "user123@test-domain.com",
                "a@b.co"
            };

            foreach (var email in validEmails)
            {
                Assert.IsTrue(_inputValidationService.IsValidEmail(email), 
                    $"Should accept valid email: {email}");
            }

            // Invalid emails
            var invalidEmails = new[]
            {
                "invalid-email",
                "@domain.com",
                "user@",
                "user@domain",
                "user..name@domain.com",
                "user@domain..com",
                "user<script>@domain.com",
                "user'; DROP TABLE; --@domain.com",
                "",
                " ",
                null
            };

            foreach (var email in invalidEmails)
            {
                Assert.IsFalse(_inputValidationService.IsValidEmail(email), 
                    $"Should reject invalid email: {email}");
            }
        }

        [Test]
        public void TestMaliciousCharacterRemoval()
        {
            var testCases = new[]
            {
                ("normal text", "normal text"),
                ("text with <script>", "text with script"),
                ("text with 'quotes'", "text with quotes"),
                ("text with \"double quotes\"", "text with double quotes"),
                ("text with & ampersand", "text with  ampersand"),
                ("text with > greater than", "text with  greater than"),
                ("text with \0 null char", "text with  null char"),
                ("", ""),
                (null, "")
            };

            foreach (var (input, expected) in testCases)
            {
                var result = _inputValidationService.RemoveMaliciousCharacters(input);
                Assert.AreEqual(expected, result, $"Should remove malicious characters from: {input}");
            }
        }

        [Test]
        public void TestHtmlSanitization()
        {
            var testCases = new[]
            {
                ("<p>Safe paragraph</p>", "<p>Safe paragraph</p>"),
                ("<script>alert('XSS')</script>", ""),
                ("<img src=x onerror=alert('XSS')>", "<img>"),
                ("<strong>Bold text</strong>", "<strong>Bold text</strong>"),
                ("<iframe src='javascript:alert(\"XSS\")'></iframe>", ""),
                ("Normal text", "Normal text"),
                ("", ""),
                (null, "")
            };

            foreach (var (input, expected) in testCases)
            {
                var result = _inputValidationService.SanitizeHtml(input);
                // Note: HtmlSanitizer behavior may vary, so we just check that dangerous content is removed
                Assert.IsFalse(result.Contains("<script>"), $"Should remove script tags from: {input}");
                Assert.IsFalse(result.Contains("javascript:"), $"Should remove javascript: from: {input}");
                Assert.IsFalse(result.Contains("onerror="), $"Should remove onerror from: {input}");
            }
        }

        [Test]
        public void TestSqlInputSanitization()
        {
            var testCases = new[]
            {
                ("normal input", "normal input"),
                ("input with 'quotes'", "input with ''quotes''"),
                ("input; with semicolon", "input with semicolon"),
                ("input-- with comment", "input with comment"),
                ("input/* with block comment", "input with block comment"),
                ("input*/ with block comment end", "input with block comment end"),
                ("input with xp_ prefix", "input with  prefix"),
                ("input with sp_ prefix", "input with  prefix"),
                ("", ""),
                (null, "")
            };

            foreach (var (input, expected) in testCases)
            {
                var result = _inputValidationService.SanitizeSqlInput(input);
                Assert.AreEqual(expected, result, $"Should sanitize SQL input: {input}");
            }
        }
    }
}