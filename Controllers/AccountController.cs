using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace KeycloakMvcApp.Controllers
{
    public class AccountController : Controller
    {
        private readonly ILogger<AccountController> _logger;

        public AccountController(ILogger<AccountController> logger)
        {
            _logger = logger;
        }

        // Iniciar processo de login
        [HttpGet]
        public IActionResult Login(string returnUrl = "/")
        {
            // Se já está autenticado, redireciona para a URL de retorno
            if (User.Identity?.IsAuthenticated == true)
            {
                return LocalRedirect(returnUrl);
            }

            // Armazena a URL de retorno para usar após o login
            var authenticationProperties = new AuthenticationProperties
            {
                RedirectUri = returnUrl
            };

            return Challenge(authenticationProperties, OpenIdConnectDefaults.AuthenticationScheme);
        }

        // Processo de logout
        [HttpPost]
        [Authorize]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Logout()
        {
            _logger.LogInformation("Usuário {User} fazendo logout", User.Identity?.Name);

            // Fazer logout local (limpar cookies)
            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

            // Fazer logout no Keycloak
            var authenticationProperties = new AuthenticationProperties
            {
                RedirectUri = Url.Action("LoggedOut", "Account")
            };

            return SignOut(authenticationProperties, OpenIdConnectDefaults.AuthenticationScheme);
        }

        // Página de logout GET (para casos onde não é possível usar POST)
        [HttpGet]
        [Authorize]
        public async Task<IActionResult> LogoutGet()
        {
            _logger.LogInformation("Usuário {User} fazendo logout via GET", User.Identity?.Name);

            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

            var authenticationProperties = new AuthenticationProperties
            {
                RedirectUri = Url.Action("LoggedOut", "Account")
            };

            return SignOut(authenticationProperties, OpenIdConnectDefaults.AuthenticationScheme);
        }

        // Página após logout
        [HttpGet]
        public IActionResult LoggedOut()
        {
            if (User.Identity?.IsAuthenticated == true)
            {
                // Se ainda está autenticado, redireciona para logout
                return RedirectToAction("Logout");
            }

            return View();
        }

        // Página de acesso negado
        [HttpGet]
        public IActionResult AccessDenied(string returnUrl = null)
        {
            ViewBag.ReturnUrl = returnUrl;
            return View();
        }

        // Informações do usuário logado
        [HttpGet]
        [Authorize]
        public IActionResult UserInfo()
        {
            var userClaims = User.Claims.ToDictionary(c => c.Type, c => c.Value);
            return Json(userClaims);
        }
    }
}