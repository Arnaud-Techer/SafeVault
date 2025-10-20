using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Services
{
    public interface IUserService
    {
        Task<User?> GetUserByIdAsync(int userId);
        Task<User?> GetUserByUsernameAsync(string username);
        Task<User?> GetUserByEmailAsync(string email);
        Task<User> CreateUserAsync(string username, string email, string password);
        Task<bool> UpdateUserAsync(int userId, string? username = null, string? email = null);
        Task<bool> DeleteUserAsync(int userId);
        Task<bool> UserExistsAsync(string username, string email);
        Task<int> GetUserCountAsync();
        Task<IEnumerable<User>> GetAllUsersAsync();
        Task<bool> UpdateUserAsync(User user);
    }

    public class UserService : IUserService
    {
        private readonly SafeVaultDbContext _context;
        private readonly IInputValidationService _inputValidation;

        public UserService(SafeVaultDbContext context, IInputValidationService inputValidation)
        {
            _context = context;
            _inputValidation = inputValidation;
        }

        public async Task<User?> GetUserByIdAsync(int userId)
        {
            // Use parameterized query to prevent SQL injection
            return await _context.Users
                .FirstOrDefaultAsync(u => u.UserId == userId);
        }

        public async Task<User?> GetUserByUsernameAsync(string username)
        {
            if (!_inputValidation.IsValidUsername(username))
                throw new ArgumentException("Invalid username format");

            // Sanitize input before query
            var sanitizedUsername = _inputValidation.RemoveMaliciousCharacters(username);
            
            return await _context.Users
                .FirstOrDefaultAsync(u => u.Username == sanitizedUsername);
        }

        public async Task<User?> GetUserByEmailAsync(string email)
        {
            if (!_inputValidation.IsValidEmail(email))
                throw new ArgumentException("Invalid email format");

            // Sanitize input before query
            var sanitizedEmail = _inputValidation.RemoveMaliciousCharacters(email);
            
            return await _context.Users
                .FirstOrDefaultAsync(u => u.Email == sanitizedEmail);
        }

        public async Task<User> CreateUserAsync(string username, string email, string password)
        {
            // Validate inputs
            if (!_inputValidation.IsValidUsername(username))
                throw new ArgumentException("Invalid username format");
            
            if (!_inputValidation.IsValidEmail(email))
                throw new ArgumentException("Invalid email format");

            if (string.IsNullOrWhiteSpace(password))
                throw new ArgumentException("Password is required");

            // Check for SQL injection and XSS attempts
            if (_inputValidation.ContainsSqlInjection(username) || _inputValidation.ContainsSqlInjection(email))
                throw new ArgumentException("Input contains potentially malicious content");

            if (_inputValidation.ContainsXssAttempt(username) || _inputValidation.ContainsXssAttempt(email))
                throw new ArgumentException("Input contains potentially malicious content");

            // Sanitize inputs
            var sanitizedUsername = _inputValidation.RemoveMaliciousCharacters(username);
            var sanitizedEmail = _inputValidation.RemoveMaliciousCharacters(email);

            // Check if user already exists
            if (await UserExistsAsync(sanitizedUsername, sanitizedEmail))
                throw new InvalidOperationException("User already exists");

            // Note: Password hashing should be done by AuthenticationService
            // This method is kept for backward compatibility but should not be used directly
            throw new InvalidOperationException("Use AuthenticationService.RegisterAsync instead of this method");
        }

        public async Task<bool> UpdateUserAsync(int userId, string? username = null, string? email = null)
        {
            var user = await GetUserByIdAsync(userId);
            if (user == null)
                return false;

            bool hasChanges = false;

            if (!string.IsNullOrEmpty(username))
            {
                if (!_inputValidation.IsValidUsername(username))
                    throw new ArgumentException("Invalid username format");
                
                if (_inputValidation.ContainsSqlInjection(username) || _inputValidation.ContainsXssAttempt(username))
                    throw new ArgumentException("Input contains potentially malicious content");

                user.Username = _inputValidation.RemoveMaliciousCharacters(username);
                hasChanges = true;
            }

            if (!string.IsNullOrEmpty(email))
            {
                if (!_inputValidation.IsValidEmail(email))
                    throw new ArgumentException("Invalid email format");
                
                if (_inputValidation.ContainsSqlInjection(email) || _inputValidation.ContainsXssAttempt(email))
                    throw new ArgumentException("Input contains potentially malicious content");

                user.Email = _inputValidation.RemoveMaliciousCharacters(email);
                hasChanges = true;
            }

            if (hasChanges)
            {
                await _context.SaveChangesAsync();
                return true;
            }

            return false;
        }

        public async Task<bool> DeleteUserAsync(int userId)
        {
            var user = await GetUserByIdAsync(userId);
            if (user == null)
                return false;

            _context.Users.Remove(user);
            await _context.SaveChangesAsync();
            return true;
        }

        public async Task<bool> UserExistsAsync(string username, string email)
        {
            // Sanitize inputs
            var sanitizedUsername = _inputValidation.RemoveMaliciousCharacters(username);
            var sanitizedEmail = _inputValidation.RemoveMaliciousCharacters(email);

            return await _context.Users
                .AnyAsync(u => u.Username == sanitizedUsername || u.Email == sanitizedEmail);
        }

        public async Task<int> GetUserCountAsync()
        {
            return await _context.Users.CountAsync();
        }

        public async Task<IEnumerable<User>> GetAllUsersAsync()
        {
            return await _context.Users
                .OrderBy(u => u.Username)
                .ToListAsync();
        }

        public async Task<bool> UpdateUserAsync(User user)
        {
            try
            {
                _context.Users.Update(user);
                await _context.SaveChangesAsync();
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
