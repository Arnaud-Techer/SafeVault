using Microsoft.AspNetCore.Mvc;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class UsersController : ControllerBase
    {
        private readonly IUserService _userService;
        private readonly IAuthenticationService _authService;
        private readonly IInputValidationService _inputValidation;
        private readonly ILogger<UsersController> _logger;

        public UsersController(
            IUserService userService,
            IAuthenticationService authService,
            IInputValidationService inputValidation,
            ILogger<UsersController> logger)
        {
            _userService = userService;
            _authService = authService;
            _inputValidation = inputValidation;
            _logger = logger;
        }

        [HttpGet("{id}")]
        public async Task<ActionResult<User>> GetUser(int id)
        {
            try
            {
                if (id <= 0)
                {
                    return BadRequest("Invalid user ID");
                }

                var user = await _userService.GetUserByIdAsync(id);
                if (user == null)
                {
                    return NotFound($"User with ID {id} not found");
                }

                return Ok(user);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving user with ID {UserId}", id);
                return StatusCode(500, "An error occurred while retrieving the user");
            }
        }

        [HttpGet("username/{username}")]
        public async Task<ActionResult<User>> GetUserByUsername(string username)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(username))
                {
                    return BadRequest("Username cannot be empty");
                }

                // Validate username format
                if (!_inputValidation.IsValidUsername(username))
                {
                    return BadRequest("Invalid username format");
                }

                // Check for malicious content
                if (_inputValidation.ContainsSqlInjection(username) || _inputValidation.ContainsXssAttempt(username))
                {
                    _logger.LogWarning("Malicious input detected in username: {Username}", username);
                    return BadRequest("Invalid input detected");
                }

                var user = await _userService.GetUserByUsernameAsync(username);
                if (user == null)
                {
                    return NotFound($"User with username '{username}' not found");
                }

                return Ok(user);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving user with username {Username}", username);
                return StatusCode(500, "An error occurred while retrieving the user");
            }
        }

        [HttpPost]
        public async Task<ActionResult<User>> CreateUser([FromBody] CreateUserRequest request)
        {
            try
            {
                if (request == null)
                {
                    return BadRequest("Request body cannot be null");
                }

                // Validate inputs
                if (string.IsNullOrWhiteSpace(request.Username))
                {
                    return BadRequest("Username is required");
                }

                if (string.IsNullOrWhiteSpace(request.Email))
                {
                    return BadRequest("Email is required");
                }

                if (string.IsNullOrWhiteSpace(request.Password))
                {
                    return BadRequest("Password is required");
                }

                // Use authentication service for user registration
                var result = await _authService.RegisterAsync(request.Username, request.Email, request.Password);

                if (result.Success && result.User != null)
                {
                    _logger.LogInformation("User created successfully: {Username}", result.User.Username);
                    
                    // Return user without password hash
                    var userResponse = new User
                    {
                        UserId = result.User.UserId,
                        Username = result.User.Username,
                        Email = result.User.Email,
                        CreatedAt = result.User.CreatedAt,
                        LastLoginAt = result.User.LastLoginAt,
                        IsActive = result.User.IsActive,
                        FailedLoginAttempts = result.User.FailedLoginAttempts,
                        LockedUntil = result.User.LockedUntil
                        // PasswordHash is intentionally excluded from response
                    };
                    
                    return CreatedAtAction(nameof(GetUser), new { id = userResponse.UserId }, userResponse);
                }

                return BadRequest(result.Message);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error creating user: Username={Username}, Email={Email}", request?.Username, request?.Email);
                return StatusCode(500, "An error occurred while creating the user");
            }
        }

        [HttpPut("{id}")]
        public async Task<ActionResult<User>> UpdateUser(int id, [FromBody] UpdateUserRequest request)
        {
            try
            {
                if (id <= 0)
                {
                    return BadRequest("Invalid user ID");
                }

                if (request == null)
                {
                    return BadRequest("Request body cannot be null");
                }

                // Sanitize inputs if provided
                string? sanitizedUsername = null;
                string? sanitizedEmail = null;

                if (!string.IsNullOrWhiteSpace(request.Username))
                {
                    sanitizedUsername = _inputValidation.RemoveMaliciousCharacters(request.Username);
                    
                    if (!_inputValidation.IsValidUsername(sanitizedUsername))
                    {
                        return BadRequest("Invalid username format");
                    }

                    if (_inputValidation.ContainsSqlInjection(request.Username) || _inputValidation.ContainsXssAttempt(request.Username))
                    {
                        _logger.LogWarning("Malicious input detected in username update: {Username}", request.Username);
                        return BadRequest("Invalid input detected");
                    }
                }

                if (!string.IsNullOrWhiteSpace(request.Email))
                {
                    sanitizedEmail = _inputValidation.RemoveMaliciousCharacters(request.Email);
                    
                    if (!_inputValidation.IsValidEmail(sanitizedEmail))
                    {
                        return BadRequest("Invalid email format");
                    }

                    if (_inputValidation.ContainsSqlInjection(request.Email) || _inputValidation.ContainsXssAttempt(request.Email))
                    {
                        _logger.LogWarning("Malicious input detected in email update: {Email}", request.Email);
                        return BadRequest("Invalid input detected");
                    }
                }

                var success = await _userService.UpdateUserAsync(id, sanitizedUsername, sanitizedEmail);
                if (!success)
                {
                    return NotFound($"User with ID {id} not found");
                }

                var updatedUser = await _userService.GetUserByIdAsync(id);
                _logger.LogInformation("User updated successfully: {UserId}", id);
                
                return Ok(updatedUser);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error updating user {UserId}", id);
                return StatusCode(500, "An error occurred while updating the user");
            }
        }

        [HttpDelete("{id}")]
        public async Task<ActionResult> DeleteUser(int id)
        {
            try
            {
                if (id <= 0)
                {
                    return BadRequest("Invalid user ID");
                }

                var success = await _userService.DeleteUserAsync(id);
                if (!success)
                {
                    return NotFound($"User with ID {id} not found");
                }

                _logger.LogInformation("User deleted successfully: {UserId}", id);
                return NoContent();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error deleting user {UserId}", id);
                return StatusCode(500, "An error occurred while deleting the user");
            }
        }
    }

    public class CreateUserRequest
    {
        public string Username { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
    }

    public class UpdateUserRequest
    {
        public string? Username { get; set; }
        public string? Email { get; set; }
    }
}
