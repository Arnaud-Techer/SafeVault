using NUnit.Framework;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class TestAuthentication
    {
        private IPasswordService _passwordService;

        [SetUp]
        public void Setup()
        {
            _passwordService = new PasswordService();
        }

        [Test]
        public void TestPasswordHashing()
        {
            // Test password hashing
            var password = "TestPassword123!";
            var hash = _passwordService.HashPassword(password);

            Assert.IsNotNull(hash);
            Assert.IsNotEmpty(hash);
            Assert.AreNotEqual(password, hash); // Hash should be different from original password
            Assert.IsTrue(hash.StartsWith("$2")); // BCrypt hashes start with $2

            // Test password verification
            Assert.IsTrue(_passwordService.VerifyPassword(password, hash));
            Assert.IsFalse(_passwordService.VerifyPassword("WrongPassword", hash));
            Assert.IsFalse(_passwordService.VerifyPassword("", hash));
            Assert.IsFalse(_passwordService.VerifyPassword(password, ""));
        }

        [Test]
        public void TestPasswordStrengthValidation()
        {
            // Test strong passwords
            var strongPasswords = new[]
            {
                "StrongPass147!",
                "MySecure@Pass1",
                "Complex#Pass2024",
                "Test258$Pass"
            };

            foreach (var password in strongPasswords)
            {
                Assert.IsTrue(_passwordService.IsPasswordStrong(password), 
                    $"Should accept strong password: {password}");
            }

            // Test weak passwords
            var weakPasswords = new[]
            {
                "weak", // Too short
                "weakpass", // No uppercase, digit, or special
                "WEAKPASS", // No lowercase, digit, or special
                "WeakPass", // No digit or special
                "WeakPass1", // No special character
                "WeakPass!", // No digit
                "password123", // Common word
                "12345678", // Only digits
                "abcdefgh", // Only lowercase
                "ABCDEFGH", // Only uppercase
                "abc123", // Sequential characters
                "qwerty123", // Sequential characters
                "" // Empty
            };

            foreach (var password in weakPasswords)
            {
                Assert.IsFalse(_passwordService.IsPasswordStrong(password), 
                    $"Should reject weak password: {password}");
            }
        }

        [Test]
        public void TestPasswordHashingConsistency()
        {
            // Test that the same password produces different hashes (due to salt)
            var password = "TestPassword123!";
            var hash1 = _passwordService.HashPassword(password);
            var hash2 = _passwordService.HashPassword(password);

            Assert.AreNotEqual(hash1, hash2, "Different salts should produce different hashes");

            // But both should verify correctly
            Assert.IsTrue(_passwordService.VerifyPassword(password, hash1));
            Assert.IsTrue(_passwordService.VerifyPassword(password, hash2));
        }

        [Test]
        public void TestPasswordVerificationEdgeCases()
        {
            var password = "TestPassword123!";
            var hash = _passwordService.HashPassword(password);

            // Test null and empty inputs
            Assert.IsFalse(_passwordService.VerifyPassword(null, hash));
            Assert.IsFalse(_passwordService.VerifyPassword("", hash));
            Assert.IsFalse(_passwordService.VerifyPassword(password, null));
            Assert.IsFalse(_passwordService.VerifyPassword(password, ""));

            // Test case sensitivity
            Assert.IsFalse(_passwordService.VerifyPassword(password.ToLower(), hash));
            Assert.IsFalse(_passwordService.VerifyPassword(password.ToUpper(), hash));

            // Test with extra characters
            Assert.IsFalse(_passwordService.VerifyPassword(password + "extra", hash));
            Assert.IsFalse(_passwordService.VerifyPassword("extra" + password, hash));
        }

        [Test]
        public void TestPasswordHashingEdgeCases()
        {
            // Test null and empty password
            Assert.Throws<ArgumentException>(() => _passwordService.HashPassword(null));
            Assert.Throws<ArgumentException>(() => _passwordService.HashPassword(""));

            // Test very long password
            var longPassword = new string('A', 1000) + "123!";
            var hash = _passwordService.HashPassword(longPassword);
            Assert.IsNotNull(hash);
            Assert.IsTrue(_passwordService.VerifyPassword(longPassword, hash));
        }

        [Test]
        public void TestPasswordStrengthSpecialCases()
        {
            // Test passwords with various special characters
            var specialCharPasswords = new[]
            {
                "Test147!",
                "Test147@",
                "Test147#",
                "Test147$",
                "Test147%",
                "Test147^",
                "Test147&",
                "Test147*",
                "Test147(",
                "Test147)",
                "Test147-",
                "Test147_",
                "Test147+",
                "Test147=",
                "Test147[",
                "Test147]",
                "Test147{",
                "Test147}",
                "Test147|",
                "Test147\\",
                "Test147:",
                "Test147;",
                "Test147\"",
                "Test147'",
                "Test147<",
                "Test147>",
                "Test147,",
                "Test147.",
                "Test147?",
                "Test147/"
            };

            foreach (var password in specialCharPasswords)
            {
                Assert.IsTrue(_passwordService.IsPasswordStrong(password), 
                    $"Should accept password with special character: {password}");
            }
        }

    }
}
