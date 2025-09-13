using keycloak.Models;
using KeycloakMvcApp.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;
using System.Security.Claims;

namespace KeycloakMvcApp.Controllers
{
    public class HomeController : Controller
    {
        private readonly ILogger<HomeController> _logger;

        public HomeController(ILogger<HomeController> logger)
        {
            _logger = logger;
        }

        // Página inicial - não requer autenticação
        public IActionResult Index()
        {
            return View();
        }

        // Página que requer autenticação
        [Authorize]
        public IActionResult Profile()
        {
            var userInfo = new UserInfoViewModel
            {
                IsAuthenticated = User.Identity?.IsAuthenticated ?? false,
                Username = User.Identity?.Name ?? "Não disponível",
                Claims = User.Claims.Select(c => new ClaimInfo
                {
                    Type = c.Type,
                    Value = c.Value
                }).ToList()
            };

            return View(userInfo);
        }

        // Página apenas para administradores
        [Authorize(Policy = "AdminOnly")]
        public IActionResult Admin()
        {
            ViewBag.Message = "Você tem acesso de administrador!";
            return View();
        }

        // Página para usuários ou administradores
        [Authorize(Policy = "UserOrAdmin")]
        public IActionResult Dashboard()
        {
            var userRoles = User.Claims
                .Where(c => c.Type == "role")
                .Select(c => c.Value)
                .ToList();

            ViewBag.UserRoles = userRoles;
            return View();
        }

        // Debug - mostrar todas as claims
        [Authorize]
        public IActionResult Debug()
        {
            var claims = User.Claims.Select(c => new { c.Type, c.Value }).ToList();
            return Json(claims);
        }

        [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
        public IActionResult Error()
        {
            return View(new Models.ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
        }
    }
}