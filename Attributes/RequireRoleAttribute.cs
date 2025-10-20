using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using SafeVault.Services;

namespace SafeVault.Attributes
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true)]
    public class RequireRoleAttribute : Attribute, IAsyncAuthorizationFilter
    {
        private readonly string[] _requiredRoles;

        public RequireRoleAttribute(params string[] roles)
        {
            _requiredRoles = roles ?? throw new ArgumentNullException(nameof(roles));
        }

        public async Task OnAuthorizationAsync(AuthorizationFilterContext context)
        {
            // Check if user is authenticated
            if (!context.HttpContext.User.Identity?.IsAuthenticated ?? true)
            {
                context.Result = new UnauthorizedObjectResult(new { message = "Authentication required" });
                return;
            }

            // Get username from claims
            var username = context.HttpContext.User.Identity.Name;
            if (string.IsNullOrEmpty(username))
            {
                context.Result = new UnauthorizedObjectResult(new { message = "Invalid user identity" });
                return;
            }

            // Get role service from DI container
            var roleService = context.HttpContext.RequestServices.GetRequiredService<IRoleService>();

            // Check if user has any of the required roles
            bool hasRequiredRole = false;
            foreach (var role in _requiredRoles)
            {
                if (await roleService.UserHasRoleAsync(username, role))
                {
                    hasRequiredRole = true;
                    break;
                }
            }

            if (!hasRequiredRole)
            {
                context.Result = new ForbidResult();
                return;
            }
        }
    }
}
