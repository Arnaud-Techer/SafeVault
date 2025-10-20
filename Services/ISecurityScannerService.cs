using SafeVault.Models;

namespace SafeVault.Services
{
    public interface ISecurityScannerService
    {
        Task<SecurityScanResult> ScanForVulnerabilitiesAsync();
        Task<SecurityScanResult> TestSqlInjectionVulnerabilitiesAsync();
        Task<SecurityScanResult> TestXssVulnerabilitiesAsync();
        Task<SecurityScanResult> TestInputValidationAsync();
        Task<SecurityScanResult> TestAuthenticationBypassAsync();
    }

    public class SecurityScanResult
    {
        public bool IsSecure { get; set; }
        public List<SecurityVulnerability> Vulnerabilities { get; set; } = new();
        public List<string> Recommendations { get; set; } = new();
        public DateTime ScanDate { get; set; } = DateTime.UtcNow;
    }

    public class SecurityVulnerability
    {
        public string Type { get; set; } = string.Empty;
        public string Severity { get; set; } = string.Empty;
        public string Description { get; set; } = string.Empty;
        public string Location { get; set; } = string.Empty;
        public string Recommendation { get; set; } = string.Empty;
    }
}
