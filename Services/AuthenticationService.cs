using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Services
{
    public interface IAuthenticationService
    {
        Task<AuthenticationResult> LoginAsync(string username, string password);
        Task<AuthenticationResult> RegisterAsync(string username, string email, string password);
        Task<bool> ChangePasswordAsync(int userId, string currentPassword, string newPassword);
        Task<bool> ResetPasswordAsync(int userId, string newPassword);
        Task<bool> LockUserAsync(int userId, TimeSpan lockDuration);
        Task<bool> UnlockUserAsync(int userId);
        Task<bool> IsUserLockedAsync(int userId);
    }

    public class AuthenticationResult
    {
        public bool Success { get; set; }
        public string Message { get; set; } = string.Empty;
        public User? User { get; set; }
        public bool IsLocked { get; set; }
        public int RemainingAttempts { get; set; }
    }

    public class AuthenticationService : IAuthenticationService
    {
        private readonly SafeVaultDbContext _context;
        private readonly IPasswordService _passwordService;
        private readonly IInputValidationService _inputValidation;
        private readonly IRoleService _roleService;
        private readonly ILogger<AuthenticationService> _logger;

        private const int MaxFailedAttempts = 5;
        private const int LockoutDurationMinutes = 15;

        public AuthenticationService(
            SafeVaultDbContext context,
            IPasswordService passwordService,
            IInputValidationService inputValidation,
            IRoleService roleService,
            ILogger<AuthenticationService> logger)
        {
            _context = context;
            _passwordService = passwordService;
            _inputValidation = inputValidation;
            _roleService = roleService;
            _logger = logger;
        }

        public async Task<AuthenticationResult> LoginAsync(string username, string password)
        {
            try
            {
                // Validate inputs
                if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                {
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Username and password are required"
                    };
                }

                // Sanitize username
                var sanitizedUsername = _inputValidation.RemoveMaliciousCharacters(username);
                
                if (!_inputValidation.IsValidUsername(sanitizedUsername))
                {
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Invalid username format"
                    };
                }

                // Check for malicious content
                if (_inputValidation.ContainsSqlInjection(username) || _inputValidation.ContainsXssAttempt(username))
                {
                    _logger.LogWarning("Malicious login attempt detected for username: {Username}", username);
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Invalid input detected"
                    };
                }

                // Find user
                var user = await _context.Users
                    .FirstOrDefaultAsync(u => u.Username == sanitizedUsername);

                if (user == null)
                {
                    _logger.LogWarning("Login attempt with non-existent username: {Username}", sanitizedUsername);
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Invalid username or password"
                    };
                }

                // Check if user is locked
                if (user.LockedUntil.HasValue && user.LockedUntil > DateTime.UtcNow)
                {
                    _logger.LogWarning("Login attempt for locked user: {Username}", sanitizedUsername);
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = $"Account is locked until {user.LockedUntil:yyyy-MM-dd HH:mm:ss} UTC",
                        IsLocked = true
                    };
                }

                // Check if user is active
                if (!user.IsActive)
                {
                    _logger.LogWarning("Login attempt for inactive user: {Username}", sanitizedUsername);
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Account is deactivated"
                    };
                }

                // Verify password
                bool passwordValid = _passwordService.VerifyPassword(password, user.PasswordHash);

                if (!passwordValid)
                {
                    // Increment failed attempts
                    user.FailedLoginAttempts++;
                    
                    if (user.FailedLoginAttempts >= MaxFailedAttempts)
                    {
                        // Lock the account
                        user.LockedUntil = DateTime.UtcNow.AddMinutes(LockoutDurationMinutes);
                        _logger.LogWarning("User account locked due to too many failed attempts: {Username}", sanitizedUsername);
                    }

                    await _context.SaveChangesAsync();

                    var remainingAttempts = Math.Max(0, MaxFailedAttempts - user.FailedLoginAttempts);
                    
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Invalid username or password",
                        RemainingAttempts = remainingAttempts,
                        IsLocked = user.LockedUntil.HasValue && user.LockedUntil > DateTime.UtcNow
                    };
                }

                // Successful login - reset failed attempts and update last login
                user.FailedLoginAttempts = 0;
                user.LockedUntil = null;
                user.LastLoginAt = DateTime.UtcNow;

                await _context.SaveChangesAsync();

                _logger.LogInformation("Successful login for user: {Username}", sanitizedUsername);

                return new AuthenticationResult
                {
                    Success = true,
                    Message = "Login successful",
                    User = user
                };
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during login for username: {Username}", username);
                return new AuthenticationResult
                {
                    Success = false,
                    Message = "An error occurred during login"
                };
            }
        }

        public async Task<AuthenticationResult> RegisterAsync(string username, string email, string password)
        {
            try
            {
                // Validate inputs
                if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password))
                {
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Username, email, and password are required"
                    };
                }

                // Validate password strength
                if (!_passwordService.IsPasswordStrong(password))
                {
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Password does not meet security requirements. Password must be at least 8 characters long and contain uppercase, lowercase, digit, and special characters."
                    };
                }

                // Sanitize inputs
                var sanitizedUsername = _inputValidation.RemoveMaliciousCharacters(username);
                var sanitizedEmail = _inputValidation.RemoveMaliciousCharacters(email);

                // Validate formats
                if (!_inputValidation.IsValidUsername(sanitizedUsername))
                {
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Invalid username format"
                    };
                }

                if (!_inputValidation.IsValidEmail(sanitizedEmail))
                {
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Invalid email format"
                    };
                }

                // Check for malicious content
                if (_inputValidation.ContainsSqlInjection(username) || _inputValidation.ContainsSqlInjection(email) ||
                    _inputValidation.ContainsXssAttempt(username) || _inputValidation.ContainsXssAttempt(email))
                {
                    _logger.LogWarning("Malicious registration attempt: Username={Username}, Email={Email}", username, email);
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Invalid input detected"
                    };
                }

                // Check if user already exists
                var existingUser = await _context.Users
                    .AnyAsync(u => u.Username == sanitizedUsername || u.Email == sanitizedEmail);

                if (existingUser)
                {
                    return new AuthenticationResult
                    {
                        Success = false,
                        Message = "Username or email already exists"
                    };
                }

                // Hash password
                var passwordHash = _passwordService.HashPassword(password);

                // Create user
                var user = new User
                {
                    Username = sanitizedUsername,
                    Email = sanitizedEmail,
                    PasswordHash = passwordHash,
                    CreatedAt = DateTime.UtcNow,
                    IsActive = true,
                    FailedLoginAttempts = 0
                };

                _context.Users.Add(user);
                await _context.SaveChangesAsync();

                // Assign default "User" role
                try
                {
                    // Ensure "User" role exists
                    var userRole = await _roleService.GetRoleByNameAsync("User");
                    if (userRole == null)
                    {
                        await _roleService.CreateRoleAsync("User", "Default user role");
                    }

                    // Assign role to user
                    await _roleService.AssignRoleToUserAsync(user.UserId, "User");
                    _logger.LogInformation("Assigned default 'User' role to new user: {Username}", sanitizedUsername);
                }
                catch (Exception roleEx)
                {
                    _logger.LogWarning(roleEx, "Failed to assign default role to user: {Username}", sanitizedUsername);
                    // Don't fail registration if role assignment fails
                }

                _logger.LogInformation("New user registered: {Username}", sanitizedUsername);

                return new AuthenticationResult
                {
                    Success = true,
                    Message = "Registration successful",
                    User = user
                };
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during registration for username: {Username}", username);
                return new AuthenticationResult
                {
                    Success = false,
                    Message = "An error occurred during registration"
                };
            }
        }

        public async Task<bool> ChangePasswordAsync(int userId, string currentPassword, string newPassword)
        {
            try
            {
                var user = await _context.Users.FindAsync(userId);
                if (user == null)
                    return false;

                // Verify current password
                if (!_passwordService.VerifyPassword(currentPassword, user.PasswordHash))
                    return false;

                // Validate new password strength
                if (!_passwordService.IsPasswordStrong(newPassword))
                    return false;

                // Hash new password
                user.PasswordHash = _passwordService.HashPassword(newPassword);
                user.FailedLoginAttempts = 0; // Reset failed attempts on password change
                user.LockedUntil = null;

                await _context.SaveChangesAsync();

                _logger.LogInformation("Password changed for user ID: {UserId}", userId);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error changing password for user ID: {UserId}", userId);
                return false;
            }
        }

        public async Task<bool> ResetPasswordAsync(int userId, string newPassword)
        {
            try
            {
                var user = await _context.Users.FindAsync(userId);
                if (user == null)
                    return false;

                // Validate new password strength
                if (!_passwordService.IsPasswordStrong(newPassword))
                    return false;

                // Hash new password
                user.PasswordHash = _passwordService.HashPassword(newPassword);
                user.FailedLoginAttempts = 0;
                user.LockedUntil = null;

                await _context.SaveChangesAsync();

                _logger.LogInformation("Password reset for user ID: {UserId}", userId);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error resetting password for user ID: {UserId}", userId);
                return false;
            }
        }

        public async Task<bool> LockUserAsync(int userId, TimeSpan lockDuration)
        {
            try
            {
                var user = await _context.Users.FindAsync(userId);
                if (user == null)
                    return false;

                user.LockedUntil = DateTime.UtcNow.Add(lockDuration);
                await _context.SaveChangesAsync();

                _logger.LogInformation("User locked: {UserId} until {LockUntil}", userId, user.LockedUntil);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error locking user ID: {UserId}", userId);
                return false;
            }
        }

        public async Task<bool> UnlockUserAsync(int userId)
        {
            try
            {
                var user = await _context.Users.FindAsync(userId);
                if (user == null)
                    return false;

                user.LockedUntil = null;
                user.FailedLoginAttempts = 0;
                await _context.SaveChangesAsync();

                _logger.LogInformation("User unlocked: {UserId}", userId);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error unlocking user ID: {UserId}", userId);
                return false;
            }
        }

        public async Task<bool> IsUserLockedAsync(int userId)
        {
            try
            {
                var user = await _context.Users.FindAsync(userId);
                if (user == null)
                    return false;

                return user.LockedUntil.HasValue && user.LockedUntil > DateTime.UtcNow;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error checking lock status for user ID: {UserId}", userId);
                return false;
            }
        }
    }
}
