using System.Text.RegularExpressions;
using Ganss.Xss;

namespace SafeVault.Services
{
    public interface IInputValidationService
    {
        string SanitizeHtml(string input);
        string SanitizeSqlInput(string input);
        bool IsValidUsername(string username);
        bool IsValidEmail(string email);
        string RemoveMaliciousCharacters(string input);
        bool ContainsSqlInjection(string input);
        bool ContainsXssAttempt(string input);
    }

    public class InputValidationService : IInputValidationService
    {
        private readonly HtmlSanitizer _htmlSanitizer;
        private readonly Regex _sqlInjectionPattern;
        private readonly Regex _xssPattern;

        public InputValidationService()
        {
            _htmlSanitizer = new HtmlSanitizer();
            
            // SQL Injection patterns - Keep it simple and effective
            _sqlInjectionPattern = new Regex(
                @"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|UNION|SCRIPT|XP_|SP_)\b)|" +
                @"(--)|(\;)|(\/\*)|(\*\/)|" +
                @"(\bOR\s+['\d]+\s*=\s*['\d]+\b)|(\bAND\s+['\d]+\s*=\s*['\d]+\b)|" +
                @"(\bWHERE\s+['\d]+\s*=\s*['\d]+\b)|(\bFROM\s+information_schema\b)|" +
                @"(\bFROM\s+sys\b)|(\bFROM\s+sysobjects\b)|" +
                @"(\bWAITFOR\s+DELAY\b)|(\bCMDSHELL\b)|(\bOPENROWSET\b)|" +
                @"(\bOPENDATASOURCE\b)|(\bBULK\s+INSERT\b)|(\bLOAD_FILE\b)|" +
                @"(\bINTO\s+OUTFILE\b)|(\bINTO\s+DUMPFILE\b)|" +
                @"(\bUNION\s+SELECT\b)|(\bUNION\s+ALL\s+SELECT\b)|" +
                @"(\bVERSION\s*\(\s*\))|(\b@@VERSION\b)|(\b@@DATABASE\b)|" +
                @"(\b0x[0-9a-fA-F]{2,})",
                RegexOptions.IgnoreCase | RegexOptions.Compiled);

            // XSS patterns - Keep it simple and effective
            _xssPattern = new Regex(
                @"<script[^>]*>.*?</script>|" +
                @"javascript:|" +
                @"on\w+\s*=|" +
                @"<iframe[^>]*>|" +
                @"<object[^>]*>|" +
                @"<embed[^>]*>|" +
                @"<link[^>]*>|" +
                @"<meta[^>]*>|" +
                @"<style[^>]*>.*?</style>|" +
                @"expression\s*\(|" +
                @"<svg[^>]*>|" +
                @"<img[^>]*onerror|" +
                @"<input[^>]*onfocus|" +
                @"<body[^>]*onload|" +
                @"<form[^>]*action\s*=\s*['""]javascript:|" +
                @"<a[^>]*href\s*=\s*['""]javascript:|" +
                @"vbscript:|" +
                @"data:text/html|" +
                @"<audio[^>]*onerror|" +
                @"<video[^>]*onerror|" +
                @"<script|" +
                @"</script>|" +
                @"alert\s*\(|" +
                @"<select[^>]*onfocus|" +
                @"<textarea[^>]*onfocus|" +
                @"<keygen[^>]*onfocus|" +
                @"<source[^>]*onerror|" +
                @"src\s*=\s*['""]?x['""]?|" +
                @"autofocus|" +
                @"onload\s*=|" +
                @"onerror\s*=|" +
                @"onfocus\s*=",
                RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.Singleline);
        }

        public string SanitizeHtml(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Use HtmlSanitizer to remove dangerous HTML
            return _htmlSanitizer.Sanitize(input);
        }

        public string SanitizeSqlInput(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Simple and effective SQL sanitization
            var sanitized = input
                .Replace("'", "''")  // Escape single quotes
                .Replace(";", "")    // Remove semicolons
                .Replace("--", "")   // Remove SQL comments
                .Replace("/*", "")   // Remove block comment start
                .Replace("*/", "")   // Remove block comment end
                .Replace("#", "")    // Remove MySQL comment
                .Replace("xp_", "")  // Remove extended procedure prefix
                .Replace("sp_", ""); // Remove stored procedure prefix

            // Clean up multiple spaces but preserve the expected format
            sanitized = sanitized.Trim();

            return sanitized;
        }

        public bool IsValidUsername(string username)
        {
            if (string.IsNullOrWhiteSpace(username))
                return false;

            // Username should be 3-50 characters, alphanumeric with underscores and hyphens
            var usernamePattern = new Regex(@"^[a-zA-Z0-9_-]{3,50}$");
            return usernamePattern.IsMatch(username) && !ContainsSqlInjection(username) && !ContainsXssAttempt(username);
        }

        public bool IsValidEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
                return false;

            try
            {
                // Basic email pattern that allows common valid characters
                var emailPattern = new Regex(@"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$");
                
                // Additional checks for common invalid patterns
                if (email.Contains("..") || email.StartsWith(".") || email.EndsWith(".") || 
                    email.Contains("@.") || email.Contains(".@") || email.StartsWith("@") || 
                    email.EndsWith("@") || email.Count(c => c == '@') != 1)
                {
                    return false;
                }
                
                return emailPattern.IsMatch(email) && !ContainsSqlInjection(email) && !ContainsXssAttempt(email);
            }
            catch
            {
                return false;
            }
        }

        public string RemoveMaliciousCharacters(string input)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            // Remove control characters and potentially dangerous characters
            var dangerousChars = new char[] { 
                '\0', '\x01', '\x02', '\x03', '\x04', '\x05', '\x06', '\x07', 
                '\x08', '\x0B', '\x0C', '\x0E', '\x0F', '\x10', '\x11', '\x12', 
                '\x13', '\x14', '\x15', '\x16', '\x17', '\x18', '\x19', '\x1A', 
                '\x1B', '\x1C', '\x1D', '\x1E', '\x1F', '<', '>', '"', '\'', 
                '&', '\x00', '\x7F'
            };

            foreach (var c in dangerousChars)
            {
                input = input.Replace(c.ToString(), "");
            }

            return input.Trim();
        }

        public bool ContainsSqlInjection(string input)
        {
            if (string.IsNullOrEmpty(input))
                return false;

            // Decode HTML entities and URL encoding to catch encoded attacks
            var htmlDecoded = System.Web.HttpUtility.HtmlDecode(input);
            var urlDecoded = System.Web.HttpUtility.UrlDecode(input);
            
            // Check for SQL injection patterns in original, HTML-decoded, and URL-decoded input
            return _sqlInjectionPattern.IsMatch(input) || 
                   _sqlInjectionPattern.IsMatch(htmlDecoded) || 
                   _sqlInjectionPattern.IsMatch(urlDecoded);
        }

        public bool ContainsXssAttempt(string input)
        {
            if (string.IsNullOrEmpty(input))
                return false;


            // Decode HTML entities and URL encoding to catch encoded attacks
            var htmlDecoded = System.Web.HttpUtility.HtmlDecode(input);
            var urlDecoded = System.Web.HttpUtility.UrlDecode(input);
            
            // Check for XSS patterns in original, HTML-decoded, and URL-decoded input
            return _xssPattern.IsMatch(input) || 
                   _xssPattern.IsMatch(htmlDecoded) || 
                   _xssPattern.IsMatch(urlDecoded);
        }
    }
}
