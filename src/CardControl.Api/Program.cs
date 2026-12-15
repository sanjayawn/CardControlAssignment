using CardControl.Api.Infrastructure;
using CardControl.Api.Infrastructure.Security;

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddCardControlOptions(builder.Configuration)
    .AddPartnerAuthentication(builder.Configuration)
    .AddCardControlServices()
    .AddDownstreamClients()
    .AddCardControlApiBehaviour()
    .AddCardControlOpenApi();

builder.Services.AddHealthChecks();

builder.WebHost.ConfigureKestrel(options =>
{
    // The body carries two short fields. Anything larger is not a request this API serves, and
    // bounding it early keeps untrusted input small.
    options.Limits.MaxRequestBodySize = 32 * 1024;
    options.AddServerHeader = false;
});

var app = builder.Build();

// Load and validate the JWE private key now, so a misconfigured key fails deployment rather than
// the partner's first request.
 app.Services.GetRequiredService<IJweKeyProvider>();

// First in the pipeline: every failure below it becomes a Problem Details response with no stack trace.
app.UseExceptionHandler();
app.UseStatusCodePages();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.UseSwaggerUI(options =>
    {
        options.SwaggerEndpoint("/openapi/v1.json", "Partner Card Control API v1");
        options.DocumentTitle = "Partner Card Control API";
    });
}

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

// Liveness/readiness probe for the AKS deployment. Deliberately anonymous and free of detail.
app.MapHealthChecks("/healthz").AllowAnonymous();

app.Run();
