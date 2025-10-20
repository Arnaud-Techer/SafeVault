using BCrypt.Net;

namespace SafeVault.Services
{
    public interface IPasswordService
    {
        string HashPassword(string password);
        bool VerifyPassword(string password, string hashedPassword);
        bool IsPasswordStrong(string password);
    }

    public class PasswordService : IPasswordService
    {
        private const int WorkFactor = 12; // BCrypt work factor (higher = more secure but slower)

        public string HashPassword(string password)
        {
            if (string.IsNullOrEmpty(password))
                throw new ArgumentException("Password cannot be null or empty", nameof(password));

            // Generate a salt and hash the password
            return BCrypt.Net.BCrypt.HashPassword(password, WorkFactor);
        }

        public bool VerifyPassword(string password, string hashedPassword)
        {
            if (string.IsNullOrEmpty(password))
                return false;

            if (string.IsNullOrEmpty(hashedPassword))
                return false;

            try
            {
                return BCrypt.Net.BCrypt.Verify(password, hashedPassword);
            }
            catch
            {
                return false;
            }
        }

        public bool IsPasswordStrong(string password)
        {
            if (string.IsNullOrEmpty(password))
                return false;

            // Password strength requirements:
            // - At least 8 characters
            // - At least one uppercase letter
            // - At least one lowercase letter
            // - At least one digit
            // - At least one special character
            // - No common weak patterns

            if (password.Length < 8)
                return false;

            bool hasUpper = password.Any(char.IsUpper);
            bool hasLower = password.Any(char.IsLower);
            bool hasDigit = password.Any(char.IsDigit);
            bool hasSpecial = password.Any(c => !char.IsLetterOrDigit(c));

            if (!hasUpper || !hasLower || !hasDigit || !hasSpecial)
                return false;

            // Check for common weak patterns
            var weakPatterns = new[]
            {
                "password", "123456", "qwerty", "abc123", "password123",
                "admin", "letmein", "welcome", "monkey", "dragon"
            };

            if (weakPatterns.Any(pattern => password.ToLower().Contains(pattern)))
                return false;

            return true;
        }

    }
}
