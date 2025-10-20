using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using NUnit.Framework;
using SafeVault.Data;
using SafeVault.Models;
using SafeVault.Services;

namespace SafeVault.Tests
{
    [TestFixture]
    public class TestRoleBasedAccessControl
    {
        private ServiceProvider _serviceProvider = null!;
        private SafeVaultDbContext _context = null!;
        private IRoleService _roleService = null!;
        private IAuthenticationService _authService = null!;
        private IUserService _userService = null!;

        [SetUp]
        public void Setup()
        {
            var services = new ServiceCollection();
            
            // Add in-memory database
            services.AddDbContext<SafeVaultDbContext>(options =>
                options.UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString()));
            
            // Add services
            services.AddScoped<IInputValidationService, InputValidationService>();
            services.AddScoped<IPasswordService, PasswordService>();
            services.AddScoped<IAuthenticationService, AuthenticationService>();
            services.AddScoped<IUserService, UserService>();
            services.AddScoped<IRoleService, RoleService>();
            services.AddLogging(builder => builder.AddConsole());
            
            _serviceProvider = services.BuildServiceProvider();
            _context = _serviceProvider.GetRequiredService<SafeVaultDbContext>();
            _roleService = _serviceProvider.GetRequiredService<IRoleService>();
            _authService = _serviceProvider.GetRequiredService<IAuthenticationService>();
            _userService = _serviceProvider.GetRequiredService<IUserService>();
            
            // Ensure database is created
            _context.Database.EnsureCreated();
        }

        [TearDown]
        public void TearDown()
        {
            _context?.Dispose();
            _serviceProvider?.Dispose();
        }

        [Test]
        public async Task TestCreateRole()
        {
            // Test creating a new role
            var role = await _roleService.CreateRoleAsync("Admin", "Administrator role");
            
            Assert.IsNotNull(role);
            Assert.AreEqual("Admin", role.Name);
            Assert.AreEqual("Administrator role", role.Description);
            Assert.IsTrue(role.IsActive);
        }

        [Test]
        public async Task TestCreateDuplicateRole()
        {
            // Create first role
            await _roleService.CreateRoleAsync("User", "Regular user role");
            
            // Try to create duplicate role
            Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await _roleService.CreateRoleAsync("User", "Another user role"));
        }

        [Test]
        public async Task TestAssignRoleToUser()
        {
            // Create role
            await _roleService.CreateRoleAsync("Admin", "Administrator role");
            
            // Register user
            var result = await _authService.RegisterAsync("testuser", "test@example.com", "TestPass123!");
            Assert.IsTrue(result.Success);
            
            // Assign admin role
            var success = await _roleService.AssignRoleToUserAsync(result.User!.UserId, "Admin");
            Assert.IsTrue(success);
            
            // Verify user has role
            var hasRole = await _roleService.UserHasRoleAsync(result.User.UserId, "Admin");
            Assert.IsTrue(hasRole);
        }

        [Test]
        public async Task TestRemoveRoleFromUser()
        {
            // Create role
            await _roleService.CreateRoleAsync("Admin", "Administrator role");
            
            // Register user
            var result = await _authService.RegisterAsync("testuser", "test@example.com", "TestPass123!");
            Assert.IsTrue(result.Success);
            
            // Assign admin role
            await _roleService.AssignRoleToUserAsync(result.User!.UserId, "Admin");
            
            // Remove admin role
            var success = await _roleService.RemoveRoleFromUserAsync(result.User.UserId, "Admin");
            Assert.IsTrue(success);
            
            // Verify user no longer has role
            var hasRole = await _roleService.UserHasRoleAsync(result.User.UserId, "Admin");
            Assert.IsFalse(hasRole);
        }

        [Test]
        public async Task TestGetUserRoles()
        {
            // Create roles
            await _roleService.CreateRoleAsync("Admin", "Administrator role");
            await _roleService.CreateRoleAsync("Moderator", "Moderator role");
            
            // Register user
            var result = await _authService.RegisterAsync("testuser", "test@example.com", "TestPass123!");
            Assert.IsTrue(result.Success);
            
            // Assign multiple roles
            await _roleService.AssignRoleToUserAsync(result.User!.UserId, "Admin");
            await _roleService.AssignRoleToUserAsync(result.User.UserId, "Moderator");
            
            // Get user roles
            var roles = await _roleService.GetUserRolesAsync(result.User.UserId);
            var roleList = roles.ToList();
            
            Assert.AreEqual(3, roleList.Count); // User (default) + Admin + Moderator
            Assert.Contains("User", roleList); // Default role assigned during registration
            Assert.Contains("Admin", roleList);
            Assert.Contains("Moderator", roleList);
        }

        [Test]
        public async Task TestGetAllRoles()
        {
            // Create multiple roles
            await _roleService.CreateRoleAsync("Admin", "Administrator role");
            await _roleService.CreateRoleAsync("Moderator", "Moderator role");
            await _roleService.CreateRoleAsync("User", "Regular user role");
            
            // Get all roles
            var roles = await _roleService.GetAllRolesAsync();
            var roleList = roles.ToList();
            
            Assert.AreEqual(3, roleList.Count);
            Assert.IsTrue(roleList.Any(r => r.Name == "Admin"));
            Assert.IsTrue(roleList.Any(r => r.Name == "Moderator"));
            Assert.IsTrue(roleList.Any(r => r.Name == "User"));
        }

        [Test]
        public async Task TestGetUsersWithRole()
        {
            // Create role
            await _roleService.CreateRoleAsync("Admin", "Administrator role");
            
            // Register multiple users
            var user1 = await _authService.RegisterAsync("admin1", "admin1@example.com", "TestPass123!");
            var user2 = await _authService.RegisterAsync("admin2", "admin2@example.com", "TestPass123!");
            var user3 = await _authService.RegisterAsync("user1", "user1@example.com", "TestPass123!");
            
            // Assign admin role to first two users
            await _roleService.AssignRoleToUserAsync(user1.User!.UserId, "Admin");
            await _roleService.AssignRoleToUserAsync(user2.User!.UserId, "Admin");
            
            // Get users with admin role
            var adminUsers = await _roleService.GetUsersWithRoleAsync("Admin");
            var adminUserList = adminUsers.ToList();
            
            Assert.AreEqual(2, adminUserList.Count);
            Assert.IsTrue(adminUserList.Any(u => u.Username == "admin1"));
            Assert.IsTrue(adminUserList.Any(u => u.Username == "admin2"));
            Assert.IsFalse(adminUserList.Any(u => u.Username == "user1"));
        }

        [Test]
        public async Task TestDefaultUserRoleAssignment()
        {
            // Register user (should automatically get "User" role)
            var result = await _authService.RegisterAsync("testuser", "test@example.com", "TestPass123!");
            Assert.IsTrue(result.Success);
            
            // Check if user has default "User" role
            var hasUserRole = await _roleService.UserHasRoleAsync(result.User!.UserId, "User");
            Assert.IsTrue(hasUserRole);
            
            // Check user roles
            var roles = await _roleService.GetUserRolesAsync(result.User.UserId);
            var roleList = roles.ToList();
            
            Assert.AreEqual(1, roleList.Count);
            Assert.Contains("User", roleList);
        }

        [Test]
        public async Task TestRoleCaseInsensitive()
        {
            // Create role with lowercase
            await _roleService.CreateRoleAsync("admin", "Administrator role");
            
            // Register user
            var result = await _authService.RegisterAsync("testuser", "test@example.com", "TestPass123!");
            Assert.IsTrue(result.Success);
            
            // Check role with different case
            var hasRole1 = await _roleService.UserHasRoleAsync(result.User!.UserId, "ADMIN");
            var hasRole2 = await _roleService.UserHasRoleAsync(result.User.UserId, "Admin");
            var hasRole3 = await _roleService.UserHasRoleAsync(result.User.UserId, "admin");
            
            // All should be false since we haven't assigned the role yet
            Assert.IsFalse(hasRole1);
            Assert.IsFalse(hasRole2);
            Assert.IsFalse(hasRole3);
            
            // Assign role with different case
            await _roleService.AssignRoleToUserAsync(result.User.UserId, "ADMIN");
            
            // Now all should be true
            hasRole1 = await _roleService.UserHasRoleAsync(result.User.UserId, "ADMIN");
            hasRole2 = await _roleService.UserHasRoleAsync(result.User.UserId, "Admin");
            hasRole3 = await _roleService.UserHasRoleAsync(result.User.UserId, "admin");
            
            Assert.IsTrue(hasRole1);
            Assert.IsTrue(hasRole2);
            Assert.IsTrue(hasRole3);
        }

        [Test]
        public async Task TestAssignNonExistentRole()
        {
            // Register user
            var result = await _authService.RegisterAsync("testuser", "test@example.com", "TestPass123!");
            Assert.IsTrue(result.Success);
            
            // Try to assign non-existent role
            var success = await _roleService.AssignRoleToUserAsync(result.User!.UserId, "NonExistentRole");
            Assert.IsFalse(success);
        }

        [Test]
        public async Task TestRemoveNonExistentRole()
        {
            // Register user
            var result = await _authService.RegisterAsync("testuser", "test@example.com", "TestPass123!");
            Assert.IsTrue(result.Success);
            
            // Try to remove non-existent role
            var success = await _roleService.RemoveRoleFromUserAsync(result.User!.UserId, "NonExistentRole");
            Assert.IsFalse(success);
        }
    }
}
