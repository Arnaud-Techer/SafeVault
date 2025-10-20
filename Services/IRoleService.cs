using SafeVault.Models;

namespace SafeVault.Services
{
    public interface IRoleService
    {
        Task<Role?> GetRoleByNameAsync(string roleName);
        Task<Role> CreateRoleAsync(string roleName, string? description = null);
        Task<bool> AssignRoleToUserAsync(int userId, string roleName);
        Task<bool> RemoveRoleFromUserAsync(int userId, string roleName);
        Task<IEnumerable<string>> GetUserRolesAsync(int userId);
        Task<IEnumerable<string>> GetUserRolesAsync(string username);
        Task<bool> UserHasRoleAsync(int userId, string roleName);
        Task<bool> UserHasRoleAsync(string username, string roleName);
        Task<IEnumerable<Role>> GetAllRolesAsync();
        Task<IEnumerable<User>> GetUsersWithRoleAsync(string roleName);
    }
}
