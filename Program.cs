using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using System.Security.Claims;

var builder = WebApplication.CreateBuilder(args);

// Adicionar logging detalhado
builder.Logging.ClearProviders();
builder.Logging.AddConsole();
builder.Logging.SetMinimumLevel(LogLevel.Debug);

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

    options.Authority = keycloakConfig["Authority"];
    options.ClientId = keycloakConfig["ClientId"];
    options.ClientSecret = keycloakConfig["ClientSecret"];
    options.ResponseType = OpenIdConnectResponseType.Code;

    // IMPORTANTE: Desabilitar validação HTTPS para desenvolvimento
    options.RequireHttpsMetadata = false;

    // URLs de callback - devem estar configuradas no Keycloak
    options.CallbackPath = "/signin-oidc";
    options.SignedOutCallbackPath = "/signout-callback-oidc";

    // Scopes necessários
    options.Scope.Clear();
    options.Scope.Add("openid");
    options.Scope.Add("profile");
    options.Scope.Add("email");
    options.Scope.Add("roles");

    // Configurar mapeamento de claims
    options.ClaimActions.Clear();

    // IMPORTANTE: Mapear claim para Name Identity
    options.ClaimActions.MapJsonKey(ClaimTypes.Name, "preferred_username");
    options.ClaimActions.MapJsonKey(ClaimTypes.Name, "name");
    options.ClaimActions.MapJsonKey(ClaimTypes.NameIdentifier, "sub");
    options.ClaimActions.MapJsonKey(ClaimTypes.Email, "email");
    options.ClaimActions.MapJsonKey(ClaimTypes.GivenName, "given_name");
    options.ClaimActions.MapJsonKey(ClaimTypes.Surname, "family_name");

    // Mapear roles (tanto singular quanto plural)
    options.ClaimActions.MapJsonKey("role", "roles");
    options.ClaimActions.MapJsonSubKey("role", "realm_access", "roles");
    options.ClaimActions.MapJsonSubKey("role", "resource_access.mvc-client", "roles");

    // Mapear outras informações importantes
    options.ClaimActions.MapJsonKey("preferred_username", "preferred_username");
    options.ClaimActions.MapJsonKey("given_name", "given_name");
    options.ClaimActions.MapJsonKey("family_name", "family_name");
    options.ClaimActions.MapJsonKey("email", "email");
    options.ClaimActions.MapJsonKey("name", "name");

    // Não deletar claims importantes
    options.ClaimActions.DeleteClaim("amr");
    options.ClaimActions.DeleteClaim("nbf");
    options.ClaimActions.DeleteClaim("exp");
    options.ClaimActions.DeleteClaim("aud");
    options.ClaimActions.DeleteClaim("nonce");
    options.ClaimActions.DeleteClaim("iat");
    options.ClaimActions.DeleteClaim("c_hash");
    options.ClaimActions.DeleteClaim("auth_time");

    // Salvar tokens para debug
    options.SaveTokens = true;

    // Timeout para desenvolvimento
    options.RemoteAuthenticationTimeout = TimeSpan.FromMinutes(5);

    // Configurar eventos com mais detalhes
    options.Events = new OpenIdConnectEvents
    {
        OnRedirectToIdentityProvider = context =>
        {
            Console.WriteLine($"=== REDIRECIONANDO PARA KEYCLOAK ===");
            Console.WriteLine($"Authority: {context.Options.Authority}");
            Console.WriteLine($"Client ID: {context.Options.ClientId}");
            Console.WriteLine($"Redirect URI: {context.ProtocolMessage.RedirectUri}");
            Console.WriteLine($"URL completa: {context.ProtocolMessage.CreateAuthenticationRequestUrl()}");
            Console.WriteLine("=====================================");
            return Task.CompletedTask;
        },

        OnAuthorizationCodeReceived = context =>
        {
            Console.WriteLine($"=== CÓDIGO DE AUTORIZAÇÃO RECEBIDO ===");
            Console.WriteLine($"Code: {context.ProtocolMessage.Code?[..10]}...");
            Console.WriteLine("======================================");
            return Task.CompletedTask;
        },

        OnTokenValidated = context =>
        {
            Console.WriteLine("=== TOKEN VALIDADO ===");

            if (context.Principal?.Identity is ClaimsIdentity identity)
            {
                // Garantir que temos um Name claim
                if (identity.FindFirst(ClaimTypes.Name) == null)
                {
                    var preferredUsername = identity.FindFirst("preferred_username")?.Value;
                    var nameFromToken = identity.FindFirst("name")?.Value;
                    var email = identity.FindFirst("email")?.Value;
                    var sub = identity.FindFirst("sub")?.Value;

                    // Usar preferred_username como nome se disponível
                    var nameToUse = nameFromToken ?? preferredUsername ?? email ?? sub ?? "Unknown User";

                    identity.AddClaim(new Claim(ClaimTypes.Name, nameToUse));
                    Console.WriteLine($"Name claim adicionado: {nameToUse}");
                }

                // Garantir que temos um NameIdentifier claim
                if (identity.FindFirst(ClaimTypes.NameIdentifier) == null)
                {
                    var sub = identity.FindFirst("sub")?.Value;
                    if (!string.IsNullOrEmpty(sub))
                    {
                        identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, sub));
                        Console.WriteLine($"NameIdentifier claim adicionado: {sub}");
                    }
                }

                // Processar roles do realm_access
                var realmAccessClaim = identity.FindFirst("realm_access");
                if (realmAccessClaim != null)
                {
                    Console.WriteLine($"Realm access encontrado: {realmAccessClaim.Value}");

                    try
                    {
                        var realmAccess = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, object>>(realmAccessClaim.Value);
                        if (realmAccess.ContainsKey("roles") && realmAccess["roles"] is System.Text.Json.JsonElement rolesElement)
                        {
                            foreach (var role in rolesElement.EnumerateArray())
                            {
                                var roleValue = role.GetString();
                                if (!string.IsNullOrEmpty(roleValue))
                                {
                                    identity.AddClaim(new Claim("role", roleValue));
                                    Console.WriteLine($"Role adicionada: {roleValue}");
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"Erro ao processar realm_access: {ex.Message}");
                    }
                }

                // Processar roles do resource_access
                var resourceAccessClaim = identity.FindFirst("resource_access");
                if (resourceAccessClaim != null)
                {
                    Console.WriteLine($"Resource access encontrado: {resourceAccessClaim.Value}");

                    try
                    {
                        var resourceAccess = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, object>>(resourceAccessClaim.Value);
                        if (resourceAccess.ContainsKey("myclient") && resourceAccess["myclient"] is System.Text.Json.JsonElement clientElement)
                        {
                            var clientData = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, object>>(clientElement.GetRawText());
                            if (clientData.ContainsKey("roles") && clientData["roles"] is System.Text.Json.JsonElement clientRolesElement)
                            {
                                foreach (var role in clientRolesElement.EnumerateArray())
                                {
                                    var roleValue = role.GetString();
                                    if (!string.IsNullOrEmpty(roleValue))
                                    {
                                        identity.AddClaim(new Claim("client_role", roleValue));
                                        Console.WriteLine($"Client role adicionada: {roleValue}");
                                    }
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"Erro ao processar resource_access: {ex.Message}");
                    }
                }
            }

            var claims = context.Principal.Claims
                .Select(c => $"{c.Type}: {c.Value}")
                .ToList();

            Console.WriteLine("Claims finais:");
            claims.ForEach(c => Console.WriteLine($"  {c}"));
            Console.WriteLine($"User.Identity.Name será: {context.Principal.Identity.Name}");
            Console.WriteLine("======================");

            return Task.CompletedTask;
        },

        OnAuthenticationFailed = context =>
        {
            Console.WriteLine($"=== FALHA NA AUTENTICAÇÃO ===");
            Console.WriteLine($"Erro: {context.Exception?.Message}");
            Console.WriteLine($"Stack Trace: {context.Exception?.StackTrace}");
            Console.WriteLine("==============================");

            // Redirecionar para uma página de erro
            context.Response.Redirect("/Home/Error");
            context.HandleResponse();

            return Task.CompletedTask;
        },

        OnRemoteFailure = context =>
        {
            Console.WriteLine($"=== FALHA REMOTA ===");
            Console.WriteLine($"Erro: {context.Failure?.Message}");
            Console.WriteLine($"Stack Trace: {context.Failure?.StackTrace}");
            Console.WriteLine("====================");

            // Redirecionar para uma página de erro
            context.Response.Redirect("/Home/Error");
            context.HandleResponse();

            return Task.CompletedTask;
        },

        OnMessageReceived = context =>
        {
            Console.WriteLine($"=== MENSAGEM RECEBIDA ===");
            Console.WriteLine($"Request Path: {context.Request.Path}");
            Console.WriteLine($"Query String: {context.Request.QueryString}");
            Console.WriteLine("=========================");
            return Task.CompletedTask;
        }
    };
});

// Configurar autorização
builder.Services.AddAuthorization(options =>
{
    // Políticas baseadas em roles do Keycloak
    options.AddPolicy("AdminOnly", policy =>
        policy.RequireClaim("role", "admin"));

    options.AddPolicy("UserOrAdmin", policy =>
        policy.RequireAssertion(context =>
            context.User.HasClaim("role", "user") ||
            context.User.HasClaim("role", "admin")));

    options.AddPolicy("RequireAuthentication", policy =>
        policy.RequireAuthenticatedUser());

    // Políticas baseadas em permissões customizadas
    options.AddPolicy("ManageUsers", policy =>
        policy.RequireClaim("role", "manage_users"));

    options.AddPolicy("ViewReports", policy =>
        policy.RequireClaim("role", "view_reports"));

    options.AddPolicy("EditProducts", policy =>
        policy.RequireClaim("role", "edit_products"));

    // Políticas baseadas em client roles
    options.AddPolicy("AppManageUsers", policy =>
        policy.RequireClaim("app_permissions", "app:manage_users"));

    // Políticas baseadas em atributos customizados
    options.AddPolicy("FinanceDepartment", policy =>
        policy.RequireClaim("department", "finance"));

    options.AddPolicy("HighAccessLevel", policy =>
        policy.RequireAssertion(context =>
        {
            var accessLevel = context.User.FindFirst("access_level")?.Value;
            return int.TryParse(accessLevel, out int level) && level >= 3;
        }));

    // Política complexa combinando múltiplos critérios
    options.AddPolicy("FinancialReports", policy =>
        policy.RequireAssertion(context =>
            context.User.HasClaim("role", "view_reports") &&
            (context.User.HasClaim("department", "finance") ||
             context.User.HasClaim("role", "admin"))
        ));
});

var app = builder.Build();

// Configure o pipeline de requisições HTTP
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}
else
{
    app.UseDeveloperExceptionPage();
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