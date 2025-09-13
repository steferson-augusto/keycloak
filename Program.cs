using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = WebApplication.CreateBuilder(args);

// Adicionar serviços ao container
builder.Services.AddControllersWithViews();

// Configurar autenticação com Keycloak
builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
})
.AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options =>
{
    options.LoginPath = "/Account/Login";
    options.LogoutPath = "/Account/Logout";
    options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
    options.SlidingExpiration = true;
})
.AddOpenIdConnect(OpenIdConnectDefaults.AuthenticationScheme, options =>
{
    // Configurações do Keycloak
    var keycloakConfig = builder.Configuration.GetSection("Keycloak");

    options.RequireHttpsMetadata = false;
    options.Authority = keycloakConfig["Authority"];
    options.ClientId = keycloakConfig["ClientId"];
    options.ClientSecret = keycloakConfig["ClientSecret"];
    options.ResponseType = OpenIdConnectResponseType.Code;

    // Scopes necessários
    options.Scope.Clear();
    options.Scope.Add("openid");
    options.Scope.Add("profile");
    options.Scope.Add("email");
    options.Scope.Add("roles");

    // Configurar mapeamento de claims
    options.ClaimActions.MapJsonKey("role", "roles");
    options.ClaimActions.MapJsonKey("preferred_username", "preferred_username");

    // Salvar tokens
    options.SaveTokens = true;

    // URLs de callback
    options.CallbackPath = "/signin-oidc";
    options.SignedOutCallbackPath = "/signout-callback-oidc";

    // Configurar eventos
    options.Events = new OpenIdConnectEvents
    {
        OnTokenValidated = context =>
        {
            // Log das claims recebidas para debug
            var claims = context.Principal.Claims
                .Select(c => $"{c.Type}: {c.Value}")
                .ToList();

            Console.WriteLine("=== Claims recebidas do Keycloak ===");
            claims.ForEach(Console.WriteLine);
            Console.WriteLine("================================");

            return Task.CompletedTask;
        },
        OnAuthenticationFailed = context =>
        {
            Console.WriteLine($"Falha na autenticação: {context.Exception?.Message}");
            return Task.CompletedTask;
        },
        OnRedirectToIdentityProvider = context =>
        {
            Console.WriteLine($"Redirecionando para: {context.ProtocolMessage.IssuerAddress}");
            return Task.CompletedTask;
        }
    };
});

// Configurar autorização
builder.Services.AddAuthorization(options =>
{
    // Política baseada em roles do Keycloak
    options.AddPolicy("AdminOnly", policy =>
        policy.RequireClaim("role", "admin"));

    options.AddPolicy("UserOrAdmin", policy =>
        policy.RequireAssertion(context =>
            context.User.HasClaim("role", "user") ||
            context.User.HasClaim("role", "admin")));

    options.AddPolicy("RequireAuthentication", policy =>
        policy.RequireAuthenticatedUser());
});

var app = builder.Build();

// Configure o pipeline de requisições HTTP
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();

app.UseRouting();

// Importante: UseAuthentication deve vir antes de UseAuthorization
app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();