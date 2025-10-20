using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;

namespace SafeVault.Services
{
    public class RoleService : IRoleService
    {
        private readonly SafeVaultDbContext _context;
        private readonly ILogger<RoleService> _logger;

        public RoleService(SafeVaultDbContext context, ILogger<RoleService> logger)
        {
            _context = context;
            _logger = logger;
        }

        public async Task<Role?> GetRoleByNameAsync(string roleName)
        {
            try
            {
                return await _context.Roles
                    .FirstOrDefaultAsync(r => r.Name.ToLower() == roleName.ToLower() && r.IsActive);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting role by name: {RoleName}", roleName);
                return null;
            }
        }

        public async Task<Role> CreateRoleAsync(string roleName, string? description = null)
        {
            try
            {
                // Check if role already exists
                var existingRole = await GetRoleByNameAsync(roleName);
                if (existingRole != null)
                {
                    throw new InvalidOperationException($"Role '{roleName}' already exists");
                }

                var role = new Role
                {
                    Name = roleName,
                    Description = description,
                    CreatedAt = DateTime.UtcNow,
                    IsActive = true
                };

                _context.Roles.Add(role);
                await _context.SaveChangesAsync();

                _logger.LogInformation("Created new role: {RoleName}", roleName);
                return role;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error creating role: {RoleName}", roleName);
                throw;
            }
        }

        public async Task<bool> AssignRoleToUserAsync(int userId, string roleName)
        {
            try
            {
                var role = await GetRoleByNameAsync(roleName);
                if (role == null)
                {
                    _logger.LogWarning("Role not found: {RoleName}", roleName);
                    return false;
                }

                // Check if user already has this role
                var existingUserRole = await _context.UserRoles
                    .FirstOrDefaultAsync(ur => ur.UserId == userId && ur.RoleId == role.RoleId);

                if (existingUserRole != null)
                {
                    _logger.LogWarning("User {UserId} already has role {RoleName}", userId, roleName);
                    return false;
                }

                var userRole = new UserRole
                {
                    UserId = userId,
                    RoleId = role.RoleId,
                    AssignedAt = DateTime.UtcNow
                };

                _context.UserRoles.Add(userRole);
                await _context.SaveChangesAsync();

                _logger.LogInformation("Assigned role {RoleName} to user {UserId}", roleName, userId);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error assigning role {RoleName} to user {UserId}", roleName, userId);
                return false;
            }
        }

        public async Task<bool> RemoveRoleFromUserAsync(int userId, string roleName)
        {
            try
            {
                var role = await GetRoleByNameAsync(roleName);
                if (role == null)
                {
                    _logger.LogWarning("Role not found: {RoleName}", roleName);
                    return false;
                }

                var userRole = await _context.UserRoles
                    .FirstOrDefaultAsync(ur => ur.UserId == userId && ur.RoleId == role.RoleId);

                if (userRole == null)
                {
                    _logger.LogWarning("User {UserId} does not have role {RoleName}", userId, roleName);
                    return false;
                }

                _context.UserRoles.Remove(userRole);
                await _context.SaveChangesAsync();

                _logger.LogInformation("Removed role {RoleName} from user {UserId}", roleName, userId);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error removing role {RoleName} from user {UserId}", roleName, userId);
                return false;
            }
        }

        public async Task<IEnumerable<string>> GetUserRolesAsync(int userId)
        {
            try
            {
                return await _context.UserRoles
                    .Where(ur => ur.UserId == userId)
                    .Include(ur => ur.Role)
                    .Where(ur => ur.Role.IsActive)
                    .Select(ur => ur.Role.Name)
                    .ToListAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting roles for user {UserId}", userId);
                return new List<string>();
            }
        }

        public async Task<IEnumerable<string>> GetUserRolesAsync(string username)
        {
            try
            {
                return await _context.UserRoles
                    .Where(ur => ur.User.Username == username)
                    .Include(ur => ur.Role)
                    .Where(ur => ur.Role.IsActive)
                    .Select(ur => ur.Role.Name)
                    .ToListAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting roles for user {Username}", username);
                return new List<string>();
            }
        }

        public async Task<bool> UserHasRoleAsync(int userId, string roleName)
        {
            try
            {
                var roles = await GetUserRolesAsync(userId);
                return roles.Contains(roleName, StringComparer.OrdinalIgnoreCase);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error checking if user {UserId} has role {RoleName}", userId, roleName);
                return false;
            }
        }

        public async Task<bool> UserHasRoleAsync(string username, string roleName)
        {
            try
            {
                var roles = await GetUserRolesAsync(username);
                return roles.Contains(roleName, StringComparer.OrdinalIgnoreCase);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error checking if user {Username} has role {RoleName}", username, roleName);
                return false;
            }
        }

        public async Task<IEnumerable<Role>> GetAllRolesAsync()
        {
            try
            {
                return await _context.Roles
                    .Where(r => r.IsActive)
                    .OrderBy(r => r.Name)
                    .ToListAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting all roles");
                return new List<Role>();
            }
        }

        public async Task<IEnumerable<User>> GetUsersWithRoleAsync(string roleName)
        {
            try
            {
                return await _context.UserRoles
                    .Where(ur => ur.Role.Name.ToLower() == roleName.ToLower() && ur.Role.IsActive)
                    .Include(ur => ur.User)
                    .Select(ur => ur.User)
                    .ToListAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting users with role {RoleName}", roleName);
                return new List<User>();
            }
        }
    }
}
