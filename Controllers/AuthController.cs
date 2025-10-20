using Microsoft.AspNetCore.Mvc;
using SafeVault.Services;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly IAuthenticationService _authService;
        private readonly ILogger<AuthController> _logger;

        public AuthController(IAuthenticationService authService, ILogger<AuthController> logger)
        {
            _authService = authService;
            _logger = logger;
        }

        [HttpPost("login")]
        public async Task<ActionResult<LoginResponse>> Login([FromBody] LoginRequest request)
        {
            try
            {
                if (request == null)
                {
                    return BadRequest(new LoginResponse
                    {
                        Success = false,
                        Message = "Request body cannot be null"
                    });
                }

                if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
                {
                    return BadRequest(new LoginResponse
                    {
                        Success = false,
                        Message = "Username and password are required"
                    });
                }

                var result = await _authService.LoginAsync(request.Username, request.Password);

                if (result.Success)
                {
                    return Ok(new LoginResponse
                    {
                        Success = true,
                        Message = result.Message,
                        UserId = result.User?.UserId,
                        Username = result.User?.Username,
                        Email = result.User?.Email,
                        LastLoginAt = result.User?.LastLoginAt
                    });
                }

                var statusCode = result.IsLocked ? 423 : 401; // 423 = Locked, 401 = Unauthorized
                
                return StatusCode(statusCode, new LoginResponse
                {
                    Success = false,
                    Message = result.Message,
                    IsLocked = result.IsLocked,
                    RemainingAttempts = result.RemainingAttempts
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during login for username: {Username}", request?.Username);
                return StatusCode(500, new LoginResponse
                {
                    Success = false,
                    Message = "An error occurred during login"
                });
            }
        }

        [HttpPost("register")]
        public async Task<ActionResult<RegisterResponse>> Register([FromBody] RegisterRequest request)
        {
            try
            {
                if (request == null)
                {
                    return BadRequest(new RegisterResponse
                    {
                        Success = false,
                        Message = "Request body cannot be null"
                    });
                }

                if (string.IsNullOrWhiteSpace(request.Username) || 
                    string.IsNullOrWhiteSpace(request.Email) || 
                    string.IsNullOrWhiteSpace(request.Password))
                {
                    return BadRequest(new RegisterResponse
                    {
                        Success = false,
                        Message = "Username, email, and password are required"
                    });
                }

                var result = await _authService.RegisterAsync(request.Username, request.Email, request.Password);

                if (result.Success)
                {
                    return CreatedAtAction(nameof(Register), new { id = result.User?.UserId }, new RegisterResponse
                    {
                        Success = true,
                        Message = result.Message,
                        UserId = result.User?.UserId,
                        Username = result.User?.Username,
                        Email = result.User?.Email,
                        CreatedAt = result.User?.CreatedAt
                    });
                }

                return BadRequest(new RegisterResponse
                {
                    Success = false,
                    Message = result.Message
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during registration for username: {Username}", request?.Username);
                return StatusCode(500, new RegisterResponse
                {
                    Success = false,
                    Message = "An error occurred during registration"
                });
            }
        }

        [HttpPost("change-password")]
        public async Task<ActionResult<ChangePasswordResponse>> ChangePassword([FromBody] ChangePasswordRequest request)
        {
            try
            {
                if (request == null)
                {
                    return BadRequest(new ChangePasswordResponse
                    {
                        Success = false,
                        Message = "Request body cannot be null"
                    });
                }

                if (request.UserId <= 0)
                {
                    return BadRequest(new ChangePasswordResponse
                    {
                        Success = false,
                        Message = "Valid user ID is required"
                    });
                }

                if (string.IsNullOrWhiteSpace(request.CurrentPassword) || string.IsNullOrWhiteSpace(request.NewPassword))
                {
                    return BadRequest(new ChangePasswordResponse
                    {
                        Success = false,
                        Message = "Current password and new password are required"
                    });
                }

                var success = await _authService.ChangePasswordAsync(request.UserId, request.CurrentPassword, request.NewPassword);

                if (success)
                {
                    return Ok(new ChangePasswordResponse
                    {
                        Success = true,
                        Message = "Password changed successfully"
                    });
                }

                return BadRequest(new ChangePasswordResponse
                {
                    Success = false,
                    Message = "Failed to change password. Please verify your current password and ensure the new password meets security requirements."
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error changing password for user ID: {UserId}", request?.UserId);
                return StatusCode(500, new ChangePasswordResponse
                {
                    Success = false,
                    Message = "An error occurred while changing password"
                });
            }
        }

        [HttpPost("unlock-user/{userId}")]
        public async Task<ActionResult<UnlockUserResponse>> UnlockUser(int userId)
        {
            try
            {
                if (userId <= 0)
                {
                    return BadRequest(new UnlockUserResponse
                    {
                        Success = false,
                        Message = "Valid user ID is required"
                    });
                }

                var success = await _authService.UnlockUserAsync(userId);

                if (success)
                {
                    return Ok(new UnlockUserResponse
                    {
                        Success = true,
                        Message = "User unlocked successfully"
                    });
                }

                return NotFound(new UnlockUserResponse
                {
                    Success = false,
                    Message = "User not found"
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error unlocking user ID: {UserId}", userId);
                return StatusCode(500, new UnlockUserResponse
                {
                    Success = false,
                    Message = "An error occurred while unlocking user"
                });
            }
        }
    }

    // Request/Response DTOs
    public class LoginRequest
    {
        public string Username { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
    }

    public class LoginResponse
    {
        public bool Success { get; set; }
        public string Message { get; set; } = string.Empty;
        public int? UserId { get; set; }
        public string? Username { get; set; }
        public string? Email { get; set; }
        public DateTime? LastLoginAt { get; set; }
        public bool IsLocked { get; set; }
        public int RemainingAttempts { get; set; }
    }

    public class RegisterRequest
    {
        public string Username { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public string Password { get; set; } = string.Empty;
    }

    public class RegisterResponse
    {
        public bool Success { get; set; }
        public string Message { get; set; } = string.Empty;
        public int? UserId { get; set; }
        public string? Username { get; set; }
        public string? Email { get; set; }
        public DateTime? CreatedAt { get; set; }
    }

    public class ChangePasswordRequest
    {
        public int UserId { get; set; }
        public string CurrentPassword { get; set; } = string.Empty;
        public string NewPassword { get; set; } = string.Empty;
    }

    public class ChangePasswordResponse
    {
        public bool Success { get; set; }
        public string Message { get; set; } = string.Empty;
    }

    public class UnlockUserResponse
    {
        public bool Success { get; set; }
        public string Message { get; set; } = string.Empty;
    }
}
