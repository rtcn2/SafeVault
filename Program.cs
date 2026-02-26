using Microsoft.AspNetCore.Components.Web;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;
using SafeVault;
using SafeVault.Services;
using SafeVault.Database;

var builder = WebAssemblyHostBuilder.CreateDefault(args);
builder.RootComponents.Add<App>("#app");
builder.RootComponents.Add<HeadOutlet>("head::after");

builder.Services.AddScoped(sp => new HttpClient { BaseAddress = new Uri(builder.HostEnvironment.BaseAddress) });

// Register input validation service
builder.Services.AddScoped<IInputValidationService, InputValidationService>();

// Register secure database service
builder.Services.AddScoped<ISecureDatabaseService, SecureDatabaseService>();

// Add configuration for database connection
builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
    {
        {"ConnectionStrings:DefaultConnection", "Server=(localdb)\\MSSQLLocalDB;Database=SafeVaultDB;Trusted_Connection=true;MultipleActiveResultSets=true"}
    });

await builder.Build().RunAsync();
