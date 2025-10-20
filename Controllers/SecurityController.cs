using Microsoft.AspNetCore.Mvc;
using SafeVault.Attributes;
using SafeVault.Services;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    [RequireRole("Admin")]
    public class SecurityController : ControllerBase
    {
        private readonly ISecurityScannerService _securityScanner;
        private readonly ILogger<SecurityController> _logger;

        public SecurityController(
            ISecurityScannerService securityScanner,
            ILogger<SecurityController> logger)
        {
            _securityScanner = securityScanner;
            _logger = logger;
        }

        /// <summary>
        /// Run comprehensive security scan
        /// </summary>
        [HttpGet("scan")]
        public async Task<IActionResult> RunSecurityScan()
        {
            try
            {
                var result = await _securityScanner.ScanForVulnerabilitiesAsync();
                
                _logger.LogInformation("Security scan completed. Vulnerabilities found: {Count}", 
                    result.Vulnerabilities.Count);

                return Ok(new
                {
                    IsSecure = result.IsSecure,
                    VulnerabilityCount = result.Vulnerabilities.Count,
                    Vulnerabilities = result.Vulnerabilities,
                    Recommendations = result.Recommendations,
                    ScanDate = result.ScanDate
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error running security scan");
                return StatusCode(500, new { message = "Security scan failed" });
            }
        }

        /// <summary>
        /// Test SQL injection vulnerabilities
        /// </summary>
        [HttpGet("test/sql-injection")]
        public async Task<IActionResult> TestSqlInjection()
        {
            try
            {
                var result = await _securityScanner.TestSqlInjectionVulnerabilitiesAsync();
                
                return Ok(new
                {
                    IsSecure = result.IsSecure,
                    VulnerabilityCount = result.Vulnerabilities.Count,
                    Vulnerabilities = result.Vulnerabilities,
                    Recommendations = result.Recommendations,
                    TestType = "SQL Injection"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error testing SQL injection vulnerabilities");
                return StatusCode(500, new { message = "SQL injection test failed" });
            }
        }

        /// <summary>
        /// Test XSS vulnerabilities
        /// </summary>
        [HttpGet("test/xss")]
        public async Task<IActionResult> TestXss()
        {
            try
            {
                var result = await _securityScanner.TestXssVulnerabilitiesAsync();
                
                return Ok(new
                {
                    IsSecure = result.IsSecure,
                    VulnerabilityCount = result.Vulnerabilities.Count,
                    Vulnerabilities = result.Vulnerabilities,
                    Recommendations = result.Recommendations,
                    TestType = "Cross-Site Scripting (XSS)"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error testing XSS vulnerabilities");
                return StatusCode(500, new { message = "XSS test failed" });
            }
        }

        /// <summary>
        /// Test input validation
        /// </summary>
        [HttpGet("test/input-validation")]
        public async Task<IActionResult> TestInputValidation()
        {
            try
            {
                var result = await _securityScanner.TestInputValidationAsync();
                
                return Ok(new
                {
                    IsSecure = result.IsSecure,
                    VulnerabilityCount = result.Vulnerabilities.Count,
                    Vulnerabilities = result.Vulnerabilities,
                    Recommendations = result.Recommendations,
                    TestType = "Input Validation"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error testing input validation");
                return StatusCode(500, new { message = "Input validation test failed" });
            }
        }

        /// <summary>
        /// Test authentication bypass vulnerabilities
        /// </summary>
        [HttpGet("test/auth-bypass")]
        public async Task<IActionResult> TestAuthenticationBypass()
        {
            try
            {
                var result = await _securityScanner.TestAuthenticationBypassAsync();
                
                return Ok(new
                {
                    IsSecure = result.IsSecure,
                    VulnerabilityCount = result.Vulnerabilities.Count,
                    Vulnerabilities = result.Vulnerabilities,
                    Recommendations = result.Recommendations,
                    TestType = "Authentication Bypass"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error testing authentication bypass");
                return StatusCode(500, new { message = "Authentication bypass test failed" });
            }
        }

        /// <summary>
        /// Get security recommendations
        /// </summary>
        [HttpGet("recommendations")]
        public IActionResult GetSecurityRecommendations()
        {
            var recommendations = new[]
            {
                "Always use parameterized queries for database operations",
                "Implement comprehensive input validation and sanitization",
                "Use Content Security Policy (CSP) headers",
                "Enable HTTPS for all communications",
                "Implement rate limiting to prevent brute force attacks",
                "Regularly update dependencies and security patches",
                "Use secure authentication mechanisms (JWT, OAuth)",
                "Implement proper session management",
                "Log all security events for monitoring",
                "Conduct regular security audits and penetration testing",
                "Use prepared statements for all database queries",
                "Validate and sanitize all user inputs",
                "Implement proper error handling without information disclosure",
                "Use secure headers (HSTS, X-Frame-Options, etc.)",
                "Implement proper access controls and authorization"
            };

            return Ok(new
            {
                Recommendations = recommendations,
                LastUpdated = DateTime.UtcNow
            });
        }
    }
}
