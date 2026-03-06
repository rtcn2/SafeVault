using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using SafeVault.Services;
using SafeVault.Database;
using SafeVault.Authorization;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);

// Add Blazor Server services
builder.Services.AddRazorPages();
builder.Services.AddServerSideBlazor();

// Register input validation service
builder.Services.AddScoped<IInputValidationService, InputValidationService>();

// Register secure database service
builder.Services.AddScoped<ISecureDatabaseService, SecureDatabaseService>();

// Register enhanced login service with Argon2 authentication
builder.Services.AddScoped<ILoginService, LoginService>();

// Register RBAC services
builder.Services.AddScoped<IAuthorizationService, AuthorizationService>();
builder.Services.AddScoped<ISessionService, SessionService>();

// Configure forwarded headers for security
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
});

// Add configuration for database connection
builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
{
    {"ConnectionStrings:DefaultConnection", "Server=(localdb)\\MSSQLLocalDB;Database=SafeVaultDB;Trusted_Connection=true;MultipleActiveResultSets=true"},
    {"TestMode", "false"}
});

var app = builder.Build();

// Configure security headers middleware
app.Use(async (context, next) =>
{
    // Comprehensive security headers
    context.Response.Headers.TryAdd("X-Content-Type-Options", "nosniff");
    context.Response.Headers.TryAdd("X-Frame-Options", "DENY");
    context.Response.Headers.TryAdd("X-XSS-Protection", "1; mode=block");
    context.Response.Headers.TryAdd("Referrer-Policy", "strict-origin-when-cross-origin");
    context.Response.Headers.TryAdd("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    
    // Content Security Policy - strict policy for XSS prevention
    var csp = "default-src 'self'; " +
              "script-src 'self' 'unsafe-eval'; " +  // Blazor requires 'unsafe-eval'
              "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; " +  // Bootstrap CSS
              "font-src 'self' https://cdn.jsdelivr.net; " +
              "img-src 'self' data: https:; " +
              "connect-src 'self'; " +
              "frame-ancestors 'none'; " +
              "base-uri 'self'; " +
              "form-action 'self'";
    
    context.Response.Headers.TryAdd("Content-Security-Policy", csp);
    
    // Strict Transport Security (if using HTTPS)
    if (context.Request.IsHttps)
    {
        context.Response.Headers.TryAdd("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
    }
    
    await next();
});

// Configure the HTTP request pipeline
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseForwardedHeaders();
app.UseRouting();

// Add session security configuration
app.UseSession();

app.MapRazorPages();
app.MapBlazorHub();
app.MapFallbackToPage("/_Host");

app.Run();
