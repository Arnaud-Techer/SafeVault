using Microsoft.AspNetCore.Mvc;
using SafeVault.Attributes;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    [RequireRole("Admin")]
    public class AdminController : ControllerBase
    {
        private readonly IRoleService _roleService;
        private readonly IUserService _userService;
        private readonly ILogger<AdminController> _logger;

        public AdminController(
            IRoleService roleService,
            IUserService userService,
            ILogger<AdminController> logger)
        {
            _roleService = roleService;
            _userService = userService;
            _logger = logger;
        }

        /// <summary>
        /// Get admin dashboard data
        /// </summary>
        [HttpGet("dashboard")]
        public async Task<IActionResult> GetDashboard()
        {
            try
            {
                var totalUsers = await _userService.GetUserCountAsync();
                var totalRoles = (await _roleService.GetAllRolesAsync()).Count();
                var adminUsers = (await _roleService.GetUsersWithRoleAsync("Admin")).Count();

                var dashboardData = new
                {
                    TotalUsers = totalUsers,
                    TotalRoles = totalRoles,
                    AdminUsers = adminUsers,
                    LastUpdated = DateTime.UtcNow
                };

                return Ok(dashboardData);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting admin dashboard data");
                return StatusCode(500, new { message = "Internal server error" });
            }
        }

        /// <summary>
        /// Get all users (Admin only)
        /// </summary>
        [HttpGet("users")]
        public async Task<IActionResult> GetAllUsers()
        {
            try
            {
                var users = await _userService.GetAllUsersAsync();
                var userList = users.Select(u => new
                {
                    u.UserId,
                    u.Username,
                    u.Email,
                    u.CreatedAt,
                    u.LastLoginAt,
                    u.IsActive,
                    u.FailedLoginAttempts,
                    u.LockedUntil
                });

                return Ok(userList);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting all users");
                return StatusCode(500, new { message = "Internal server error" });
            }
        }

        /// <summary>
        /// Get all roles
        /// </summary>
        [HttpGet("roles")]
        public async Task<IActionResult> GetAllRoles()
        {
            try
            {
                var roles = await _roleService.GetAllRolesAsync();
                return Ok(roles);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting all roles");
                return StatusCode(500, new { message = "Internal server error" });
            }
        }

        /// <summary>
        /// Create a new role
        /// </summary>
        [HttpPost("roles")]
        public async Task<IActionResult> CreateRole([FromBody] CreateRoleRequest request)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(request.Name))
                {
                    return BadRequest(new { message = "Role name is required" });
                }

                var role = await _roleService.CreateRoleAsync(request.Name, request.Description);
                return CreatedAtAction(nameof(GetAllRoles), new { id = role.RoleId }, role);
            }
            catch (InvalidOperationException ex)
            {
                return Conflict(new { message = ex.Message });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error creating role: {RoleName}", request.Name);
                return StatusCode(500, new { message = "Internal server error" });
            }
        }

        /// <summary>
        /// Assign role to user
        /// </summary>
        [HttpPost("users/{userId}/roles/{roleName}")]
        public async Task<IActionResult> AssignRoleToUser(int userId, string roleName)
        {
            try
            {
                var success = await _roleService.AssignRoleToUserAsync(userId, roleName);
                if (success)
                {
                    return Ok(new { message = $"Role '{roleName}' assigned to user {userId}" });
                }
                else
                {
                    return BadRequest(new { message = "Failed to assign role" });
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error assigning role {RoleName} to user {UserId}", roleName, userId);
                return StatusCode(500, new { message = "Internal server error" });
            }
        }

        /// <summary>
        /// Remove role from user
        /// </summary>
        [HttpDelete("users/{userId}/roles/{roleName}")]
        public async Task<IActionResult> RemoveRoleFromUser(int userId, string roleName)
        {
            try
            {
                var success = await _roleService.RemoveRoleFromUserAsync(userId, roleName);
                if (success)
                {
                    return Ok(new { message = $"Role '{roleName}' removed from user {userId}" });
                }
                else
                {
                    return BadRequest(new { message = "Failed to remove role" });
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error removing role {RoleName} from user {UserId}", roleName, userId);
                return StatusCode(500, new { message = "Internal server error" });
            }
        }

        /// <summary>
        /// Get user roles
        /// </summary>
        [HttpGet("users/{userId}/roles")]
        public async Task<IActionResult> GetUserRoles(int userId)
        {
            try
            {
                var roles = await _roleService.GetUserRolesAsync(userId);
                return Ok(roles);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting roles for user {UserId}", userId);
                return StatusCode(500, new { message = "Internal server error" });
            }
        }

        /// <summary>
        /// Get users with specific role
        /// </summary>
        [HttpGet("roles/{roleName}/users")]
        public async Task<IActionResult> GetUsersWithRole(string roleName)
        {
            try
            {
                var users = await _roleService.GetUsersWithRoleAsync(roleName);
                var userList = users.Select(u => new
                {
                    u.UserId,
                    u.Username,
                    u.Email,
                    u.CreatedAt,
                    u.IsActive
                });

                return Ok(userList);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting users with role {RoleName}", roleName);
                return StatusCode(500, new { message = "Internal server error" });
            }
        }

        /// <summary>
        /// Toggle user active status
        /// </summary>
        [HttpPut("users/{userId}/toggle-status")]
        public async Task<IActionResult> ToggleUserStatus(int userId)
        {
            try
            {
                var user = await _userService.GetUserByIdAsync(userId);
                if (user == null)
                {
                    return NotFound(new { message = "User not found" });
                }

                user.IsActive = !user.IsActive;
                await _userService.UpdateUserAsync(user);

                return Ok(new { 
                    message = $"User {user.Username} status changed to {(user.IsActive ? "Active" : "Inactive")}",
                    IsActive = user.IsActive
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error toggling user status for user {UserId}", userId);
                return StatusCode(500, new { message = "Internal server error" });
            }
        }
    }

    public class CreateRoleRequest
    {
        public string Name { get; set; } = string.Empty;
        public string? Description { get; set; }
    }
}
