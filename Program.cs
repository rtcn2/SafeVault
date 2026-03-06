using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;
using SafeVault;
using SafeVault.Services;
using SafeVault.Database;
using SafeVault.Authorization;

var builder = WebAssemblyHostBuilder.CreateDefault(args);
builder.RootComponents.Add<App>("#app");
builder.RootComponents.Add<HeadOutlet>("head::after");

builder.Services.AddScoped(sp => new HttpClient { BaseAddress = new Uri(builder.HostEnvironment.BaseAddress) });

// Register input validation service
builder.Services.AddScoped<IInputValidationService, InputValidationService>();

// Register secure database service
builder.Services.AddScoped<ISecureDatabaseService, SecureDatabaseService>();

// Register enhanced login service with Argon2 authentication
builder.Services.AddScoped<ILoginService, LoginService>();

// Register RBAC services
builder.Services.AddScoped<IAuthorizationService, AuthorizationService>();
builder.Services.AddScoped<ISessionService, SessionService>();

// Add configuration for database connection
builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
    {
        {"ConnectionStrings:DefaultConnection", "Server=(localdb)\\MSSQLLocalDB;Database=SafeVaultDB;Trusted_Connection=true;MultipleActiveResultSets=true"}
    });

await builder.Build().RunAsync();
