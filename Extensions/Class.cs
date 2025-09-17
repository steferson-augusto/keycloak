using System.Security.Claims;

namespace keycloak.Extensions
{
    public static class ClaimsPrincipalExtensions
    {
        // Obter nome do usuário com fallbacks
        public static string GetDisplayName(this ClaimsPrincipal user)
        {
            return user.Identity?.Name ??
                   user.FindFirst("name")?.Value ??
                   user.FindFirst("preferred_username")?.Value ??
                   user.FindFirst("email")?.Value ??
                   user.FindFirst(ClaimTypes.NameIdentifier)?.Value ??
                   "Unknown User";
        }

        public static string GetUsername(this ClaimsPrincipal user)
        {
            return user.FindFirst("preferred_username")?.Value ??
                   user.FindFirst(ClaimTypes.Name)?.Value ??
                   user.FindFirst("email")?.Value ??
                   "Unknown";
        }

        public static string GetFullName(this ClaimsPrincipal user)
        {
            var givenName = user.FindFirst("given_name")?.Value ?? user.FindFirst(ClaimTypes.GivenName)?.Value;
            var familyName = user.FindFirst("family_name")?.Value ?? user.FindFirst(ClaimTypes.Surname)?.Value;

            if (!string.IsNullOrEmpty(givenName) && !string.IsNullOrEmpty(familyName))
            {
                return $"{givenName} {familyName}";
            }

            return user.FindFirst("name")?.Value ?? user.GetDisplayName();
        }

        public static string GetEmail(this ClaimsPrincipal user)
        {
            return user.FindFirst("email")?.Value ??
                   user.FindFirst(ClaimTypes.Email)?.Value ??
                   "";
        }

        // Verificar roles simples
        public static bool HasRole(this ClaimsPrincipal user, string role)
        {
            return user.HasClaim("role", role);
        }

        public static bool HasAnyRole(this ClaimsPrincipal user, params string[] roles)
        {
            return roles.Any(role => user.HasClaim("role", role));
        }

        public static bool HasAllRoles(this ClaimsPrincipal user, params string[] roles)
        {
            return roles.All(role => user.HasClaim("role", role));
        }

        // Verificar permissões customizadas
        public static bool HasPermission(this ClaimsPrincipal user, string permission)
        {
            var customPermissions = user.FindFirst("custom_permissions")?.Value;
            if (string.IsNullOrEmpty(customPermissions))
                return false;

            var permissions = customPermissions.Split(',', StringSplitOptions.RemoveEmptyEntries);
            return permissions.Contains(permission);
        }

        public static bool HasAnyPermission(this ClaimsPrincipal user, params string[] permissions)
        {
            return permissions.Any(permission => user.HasPermission(permission));
        }

        // Verificar client roles
        public static bool HasClientRole(this ClaimsPrincipal user, string clientRole)
        {
            return user.HasClaim("app_permissions", clientRole) || user.HasClaim("client_role", clientRole);
        }

        // Verificar departamento
        public static bool IsInDepartment(this ClaimsPrincipal user, string department)
        {
            return user.HasClaim("department", department);
        }

        // Verificar nível de acesso
        public static bool HasAccessLevel(this ClaimsPrincipal user, int requiredLevel)
        {
            var accessLevel = user.FindFirst("access_level")?.Value;
            if (int.TryParse(accessLevel, out int userLevel))
            {
                return userLevel >= requiredLevel;
            }
            return false;
        }

        // Verificar permissão complexa
        public static bool CanAccessFinancialReports(this ClaimsPrincipal user)
        {
            return user.HasRole("view_reports") &&
                   (user.IsInDepartment("finance") || user.HasRole("admin"));
        }

        // Obter todas as permissões do usuário
        public static List<string> GetAllPermissions(this ClaimsPrincipal user)
        {
            var permissions = new List<string>();

            // Adicionar roles
            permissions.AddRange(user.Claims
                .Where(c => c.Type == "role")
                .Select(c => c.Value));

            // Adicionar permissões customizadas
            var customPermissions = user.FindFirst("custom_permissions")?.Value;
            if (!string.IsNullOrEmpty(customPermissions))
            {
                permissions.AddRange(customPermissions.Split(',', StringSplitOptions.RemoveEmptyEntries));
            }

            // Adicionar client roles
            permissions.AddRange(user.Claims
                .Where(c => c.Type == "app_permissions" || c.Type == "client_role")
                .Select(c => c.Value));

            return permissions.Distinct().ToList();
        }

        // Verificar se tem acesso a recurso específico
        public static bool CanAccessResource(this ClaimsPrincipal user, string resource, string action)
        {
            var permission = $"{action}_{resource}";
            return user.HasPermission(permission) || user.HasRole("admin");
        }
    }
}