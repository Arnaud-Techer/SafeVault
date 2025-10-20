using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NUnit.Framework;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class TestSecurityVulnerabilities
    {
        private ServiceProvider _serviceProvider = null!;
        private SafeVaultDbContext _context = null!;
        private ISecurityScannerService _securityScanner = null!;
        private IInputValidationService _inputValidation = null!;
        private IAuthenticationService _authService = null!;

        [SetUp]
        public void Setup()
        {
            var services = new ServiceCollection();
            
            // Add in-memory database
            services.AddDbContext<SafeVaultDbContext>(options =>
                options.UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString()));
            
            // Add services
            services.AddScoped<IInputValidationService, InputValidationService>();
            services.AddScoped<IPasswordService, PasswordService>();
            services.AddScoped<IAuthenticationService, AuthenticationService>();
            services.AddScoped<IUserService, UserService>();
            services.AddScoped<IRoleService, RoleService>();
            services.AddScoped<ISecurityScannerService, SecurityScannerService>();
            services.AddLogging(builder => builder.AddConsole());
            
            _serviceProvider = services.BuildServiceProvider();
            _context = _serviceProvider.GetRequiredService<SafeVaultDbContext>();
            _securityScanner = _serviceProvider.GetRequiredService<ISecurityScannerService>();
            _inputValidation = _serviceProvider.GetRequiredService<IInputValidationService>();
            _authService = _serviceProvider.GetRequiredService<IAuthenticationService>();
            
            // Ensure database is created
            _context.Database.EnsureCreated();
        }

        [TearDown]
        public void TearDown()
        {
            _context?.Dispose();
            _serviceProvider?.Dispose();
        }

        [Test]
        public async Task TestSqlInjectionAttackScenarios()
        {
            // Test various SQL injection attack patterns
            var sqlInjectionAttacks = new[]
            {
                // Classic SQL injection
                "'; DROP TABLE Users; --",
                "1' OR '1'='1",
                "admin'--",
                
                // Union-based attacks
                "1' UNION SELECT * FROM Users --",
                "1' UNION SELECT username, password FROM Users --",
                "1' UNION SELECT table_name FROM information_schema.tables --",
                
                // Boolean-based blind SQL injection
                "1' AND 1=1 --",
                "1' AND 1=2 --",
                "1' AND (SELECT COUNT(*) FROM Users) > 0 --",
                
                // Time-based blind SQL injection
                "1'; WAITFOR DELAY '00:00:05' --",
                "1'; IF (1=1) WAITFOR DELAY '00:00:05' --",
                
                // Error-based SQL injection
                "1' AND (SELECT * FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a) --",
                
                // Stored procedure attacks
                "'; EXEC xp_cmdshell('dir'); --",
                "'; EXEC sp_configure 'show advanced options', 1; --",
                
                // Comment-based attacks
                "admin'/**/OR/**/1=1--",
                "admin'/*comment*/OR/*comment*/1=1--",
                
                // Alternative encoding attacks
                "admin'%20OR%201=1--",
                "admin'%27%20OR%20%271%27=%271--",
                
                // Second-order SQL injection
                "'; INSERT INTO Users VALUES ('hacker', 'evil@evil.com'); --",
                "'; UPDATE Users SET Username='hacked' WHERE 1=1; --",
                "'; DELETE FROM Users WHERE 1=1; --"
            };

            foreach (var attack in sqlInjectionAttacks)
            {
                // Test input validation detection
                Assert.IsTrue(_inputValidation.ContainsSqlInjection(attack), 
                    $"SQL injection attack should be detected: {attack}");

                // Test sanitization - should escape quotes and remove dangerous patterns
                var sanitized = _inputValidation.SanitizeSqlInput(attack);
                Assert.IsFalse(sanitized.Contains("--") || sanitized.Contains(";") || 
                    sanitized.Contains("/*") || sanitized.Contains("*/"),
                    $"SQL injection should be sanitized: {attack} -> {sanitized}");

                // Test that Entity Framework parameterized queries prevent injection
                try
                {
                    var user = await _context.Users
                        .FirstOrDefaultAsync(u => u.Username == attack);
                    
                    // If we get here, parameterized queries are working correctly
                    Assert.IsNull(user, "Malicious input should not match any user");
                }
                catch (Exception ex)
                {
                    Assert.Fail($"Parameterized query failed with malicious input: {ex.Message}");
                }
            }
        }

        [Test]
        public async Task TestXssAttackScenarios()
        {
            // Test various XSS attack patterns
            var xssAttacks = new[]
            {
                // Basic script injection
                "<script>alert('XSS')</script>",
                "<script>document.location='http://evil.com'</script>",
                "<script>document.cookie</script>",
                
                // Image-based XSS
                "<img src=x onerror=alert('XSS')>",
                "<img src=\"javascript:alert('XSS')\">",
                "<img src=x onerror=document.location='http://evil.com'>",
                
                // Event handler XSS
                "<body onload=alert('XSS')>",
                "<input onfocus=alert('XSS') autofocus>",
                "<select onfocus=alert('XSS') autofocus>",
                "<textarea onfocus=alert('XSS') autofocus>",
                
                // Iframe XSS
                "<iframe src='javascript:alert(\"XSS\")'></iframe>",
                "<iframe src='data:text/html,<script>alert(\"XSS\")</script>'></iframe>",
                
                // Object/Embed XSS
                "<object data='javascript:alert(\"XSS\")'></object>",
                "<embed src='javascript:alert(\"XSS\")'>",
                
                // Link XSS
                "<a href='javascript:alert(\"XSS\")'>Click me</a>",
                "<link rel='stylesheet' href='javascript:alert(\"XSS\")'>",
                
                // Meta XSS
                "<meta http-equiv='refresh' content='0;url=javascript:alert(\"XSS\")'>",
                
                // Style XSS
                "<style>body{background:url('javascript:alert(\"XSS\")')}</style>",
                "<div style='background:url(javascript:alert(\"XSS\"))'>",
                
                // Expression XSS (IE)
                "<div style='background:expression(alert(\"XSS\"))'>",
                
                // SVG XSS
                "<svg onload=alert('XSS')>",
                "<svg><script>alert('XSS')</script></svg>",
                
                // Form XSS
                "<form action='javascript:alert(\"XSS\")'><input type=submit></form>",
                
                // Audio/Video XSS
                "<audio src=x onerror=alert('XSS')>",
                "<video><source onerror=alert('XSS')>",
                
                // Data URI XSS
                "<img src='data:image/svg+xml,<svg onload=alert(\"XSS\")>'>",
                
                // VBScript XSS (IE)
                "<script language='vbscript'>alert('XSS')</script>",
                
                // Encoded XSS
                "&lt;script&gt;alert('XSS')&lt;/script&gt;",
                "%3Cscript%3Ealert('XSS')%3C/script%3E",
                
                // Mixed case XSS
                "<ScRiPt>alert('XSS')</ScRiPt>",
                "<SCRIPT>alert('XSS')</SCRIPT>",
                
                // Null byte XSS
                "<script>alert('XSS')</script>\0",
                
                // Newline XSS
                "<script>\nalert('XSS')\n</script>",
                
                // Tab XSS
                "<script>\talert('XSS')\t</script>"
            };

            foreach (var attack in xssAttacks)
            {
                // Test XSS detection
                Assert.IsTrue(_inputValidation.ContainsXssAttempt(attack), 
                    $"XSS attack should be detected: {attack}");

                // Test HTML sanitization
                var sanitized = _inputValidation.SanitizeHtml(attack);
                Assert.IsFalse(sanitized.Contains("<script") || sanitized.Contains("javascript:") || 
                    sanitized.Contains("onerror=") || sanitized.Contains("onload=") ||
                    sanitized.Contains("onfocus=") || sanitized.Contains("onclick=") ||
                    sanitized.Contains("<iframe") || sanitized.Contains("<object") ||
                    sanitized.Contains("<embed") || sanitized.Contains("expression("),
                    $"XSS should be sanitized: {attack} -> {sanitized}");
            }
        }

        [Test]
        public async Task TestAuthenticationBypassScenarios()
        {
            // Test various authentication bypass attempts
            var bypassAttempts = new[]
            {
                // Classic SQL injection bypass
                "admin' OR '1'='1' --",
                "admin' OR 1=1 --",
                "' OR '1'='1' --",
                "' OR 1=1 --",
                
                // Comment-based bypass
                "admin'/**/OR/**/1=1--",
                "admin'/*comment*/OR/*comment*/1=1--",
                
                // Alternative operators
                "admin'||'1'='1'--",
                "admin'&&'1'='1'--",
                "admin'|'1'='1'--",
                "admin'&'1'='1'--",
                
                // Mathematical operators
                "admin'^'1'='1'--",
                "admin'%'1'='1'--",
                "admin'*'1'='1'--",
                "admin'+'1'='1'--",
                "admin'-'1'='1'--",
                "admin'/'1'='1'--",
                
                // Comparison operators
                "admin'='1'='1'--",
                "admin'<'1'='1'--",
                "admin'>'1'='1'--",
                "admin'!'1'='1'--",
                "admin'~'1'='1'--",
                
                // Alternative syntax
                "admin' OR '1'='1' #",
                "admin' OR 1=1 #",
                "admin' OR '1'='1' /*",
                "admin' OR 1=1 /*",
                
                // Case variations
                "ADMIN' OR '1'='1' --",
                "Admin' OR '1'='1' --",
                "admin' or '1'='1' --",
                "ADMIN' or '1'='1' --",
                
                // Space variations
                "admin'%20OR%20'1'='1'--",
                "admin'%09OR%09'1'='1'--",
                "admin'%0AOR%0A'1'='1'--",
                "admin'%0DOR%0D'1'='1'--",
                
                // Null byte injection
                "admin'\0' OR '1'='1' --",
                
                // Double encoding
                "admin'%2520OR%2520'1'='1'--",
                
                // Unicode encoding
                "admin'%u0020OR%u0020'1'='1'--"
            };

            foreach (var attempt in bypassAttempts)
            {
                // Test if bypass attempt is detected
                Assert.IsTrue(_inputValidation.ContainsSqlInjection(attempt), 
                    $"Authentication bypass attempt should be detected: {attempt}");

                // Test sanitization - should escape quotes and remove dangerous patterns
                var sanitized = _inputValidation.SanitizeSqlInput(attempt);
                Assert.IsFalse(sanitized.Contains("--") || sanitized.Contains("#") || 
                    sanitized.Contains("/*") || sanitized.Contains("*/"),
                    $"Authentication bypass should be sanitized: {attempt} -> {sanitized}");
            }
        }

        [Test]
        public async Task TestInputValidationBypassScenarios()
        {
            // Test various input validation bypass attempts
            var bypassAttempts = new[]
            {
                // Length bypass
                "a".PadRight(1000, 'a'), // Very long input
                "a".PadRight(10000, 'a'), // Extremely long input
                
                // Character encoding bypass
                "%3Cscript%3Ealert('XSS')%3C/script%3E", // URL encoded
                "&lt;script&gt;alert('XSS')&lt;/script&gt;", // HTML encoded
                "&#60;script&#62;alert('XSS')&#60;/script&#62;", // Numeric HTML encoded
                
                // Unicode bypass
                "\u003cscript\u003ealert('XSS')\u003c/script\u003e", // Unicode
                "\x3cscript\x3ealert('XSS')\x3c/script\x3e", // Hex encoded
                
                // Null byte injection
                "normal<script>alert('XSS')</script>\0",
                "normal'; DROP TABLE Users; --\0",
                
                // Newline and tab injection
                "normal\n<script>alert('XSS')</script>",
                "normal\t<script>alert('XSS')</script>",
                "normal\r<script>alert('XSS')</script>",
                
                // Mixed case bypass
                "<ScRiPt>alert('XSS')</ScRiPt>",
                "<SCRIPT>alert('XSS')</SCRIPT>",
                "SELECT * FROM Users", // SQL in mixed case
                
                // Comment injection
                "normal/*comment*/<script>alert('XSS')</script>",
                "normal--comment<script>alert('XSS')</script>",
                
                // Multiple encoding
                "%253Cscript%253Ealert('XSS')%253C/script%253E", // Double URL encoded
                
                // Alternative delimiters
                "normal`<script>alert('XSS')</script>`",
                "normal'<script>alert('XSS')</script>'",
                "normal\"<script>alert('XSS')</script>\"",
                
                // Whitespace variations
                "normal <script>alert('XSS')</script>",
                "normal  <script>alert('XSS')</script>",
                "normal\t<script>alert('XSS')</script>",
                "normal\n<script>alert('XSS')</script>",
                "normal\r<script>alert('XSS')</script>"
            };

            foreach (var attempt in bypassAttempts)
            {
                // Test that malicious content is still detected despite encoding
                var decoded = System.Web.HttpUtility.UrlDecode(attempt);
                if (decoded.Contains("<script") || decoded.Contains("javascript:") || 
                    decoded.Contains("SELECT") || decoded.Contains("DROP"))
                {
                    Assert.IsTrue(_inputValidation.ContainsXssAttempt(attempt) || 
                        _inputValidation.ContainsSqlInjection(attempt), 
                        $"Encoded attack should be detected: {attempt}");
                }
            }
        }

        [Test]
        public async Task TestSecurityScannerComprehensive()
        {
            // Test the security scanner service
            var result = await _securityScanner.ScanForVulnerabilitiesAsync();
            
            // The system should be secure (no high-severity vulnerabilities)
            Assert.IsTrue(result.IsSecure, "System should be secure after security scan");
            
            // Should have recommendations
            Assert.IsTrue(result.Recommendations.Count > 0, "Should provide security recommendations");
            
            // Test individual security tests
            var sqlResult = await _securityScanner.TestSqlInjectionVulnerabilitiesAsync();
            Assert.IsTrue(sqlResult.IsSecure, "SQL injection protection should be working");
            
            var xssResult = await _securityScanner.TestXssVulnerabilitiesAsync();
            Assert.IsTrue(xssResult.IsSecure, "XSS protection should be working");
            
            var inputResult = await _securityScanner.TestInputValidationAsync();
            Assert.IsTrue(inputResult.IsSecure, "Input validation should be working");
            
            var authResult = await _securityScanner.TestAuthenticationBypassAsync();
            Assert.IsTrue(authResult.IsSecure, "Authentication bypass protection should be working");
        }

        [Test]
        public async Task TestRealWorldAttackSimulation()
        {
            // Simulate a real-world attack scenario
            var maliciousUsername = "admin'; DROP TABLE Users; --";
            var maliciousEmail = "admin@evil.com<script>alert('XSS')</script>";
            var maliciousPassword = "StrongPass123!";

            // Attempt to register with malicious input
            var result = await _authService.RegisterAsync(maliciousUsername, maliciousEmail, maliciousPassword);
            
            // Registration should fail due to malicious input
            Assert.IsFalse(result.Success, "Registration with malicious input should fail");
            Assert.IsTrue(result.Message.Contains("Invalid") || result.Message.Contains("malicious"), 
                "Should return appropriate error message for malicious input");

            // Attempt to login with malicious input
            var loginResult = await _authService.LoginAsync(maliciousUsername, maliciousPassword);
            
            // Login should fail due to malicious input
            Assert.IsFalse(loginResult.Success, "Login with malicious input should fail");
            Assert.IsTrue(loginResult.Message.Contains("Invalid") || loginResult.Message.Contains("malicious"), 
                "Should return appropriate error message for malicious input");
        }

        [Test]
        public async Task TestParameterizedQueryProtection()
        {
            // Test that Entity Framework parameterized queries protect against SQL injection
            var maliciousInputs = new[]
            {
                "'; DROP TABLE Users; --",
                "1' OR '1'='1",
                "admin'--",
                "'; INSERT INTO Users VALUES ('hacker', 'evil@evil.com'); --"
            };

            foreach (var maliciousInput in maliciousInputs)
            {
                // These queries should not cause SQL injection
                var user = await _context.Users
                    .FirstOrDefaultAsync(u => u.Username == maliciousInput);
                
                Assert.IsNull(user, $"Malicious input should not match any user: {maliciousInput}");
                
                // Test with email field
                var userByEmail = await _context.Users
                    .FirstOrDefaultAsync(u => u.Email == maliciousInput);
                
                Assert.IsNull(userByEmail, $"Malicious input should not match any email: {maliciousInput}");
            }
        }
    }
}
