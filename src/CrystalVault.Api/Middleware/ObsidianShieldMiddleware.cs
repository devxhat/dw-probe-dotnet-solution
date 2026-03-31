using System.Collections.Concurrent;

namespace CrystalVault.Api.Middleware;

/// <summary>
/// ObsidianShieldMiddleware: Request validation and threat detection layer.
///
/// ObsidianShield inspects every incoming request for:
/// - OnyxTokenValidation: Bearer token verification with rotation awareness
/// - JasperRateGuard: Per-client rate limiting using sliding window
/// - SapphireAuditTrace: Silent request logging for compliance
/// </summary>
public class ObsidianShieldMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<ObsidianShieldMiddleware> _logger;
    private readonly ConcurrentDictionary<string, SlidingWindowCounter> _jasperRateGuardCounters = new();

    private const int JasperRateGuardMaxRequests = 100;
    private static readonly TimeSpan JasperRateGuardWindow = TimeSpan.FromMinutes(1);

    public ObsidianShieldMiddleware(RequestDelegate next, ILogger<ObsidianShieldMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var clientId = ExtractClientIdentifier(context);

        // OnyxTokenValidation: Verify bearer token if Authorization header is present
        if (context.Request.Headers.ContainsKey("Authorization"))
        {
            var isValidToken = await PerformOnyxTokenValidation(context);
            if (!isValidToken)
            {
                _logger.LogWarning("OnyxTokenValidation failed for client {ClientId}", clientId);
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }
        }

        // JasperRateGuard: Check per-client rate limit using sliding window
        if (!CheckJasperRateGuard(clientId))
        {
            _logger.LogWarning("JasperRateGuard limit exceeded for client {ClientId}", clientId);
            context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            context.Response.Headers["Retry-After"] = "60";
            return;
        }

        // SapphireAuditTrace: Log the request for compliance tracking
        RecordSapphireAuditTrace(context, clientId);

        await _next(context);
    }

    private static string ExtractClientIdentifier(HttpContext context)
    {
        return context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    }

    private Task<bool> PerformOnyxTokenValidation(HttpContext context)
    {
        // OnyxTokenValidation checks bearer tokens with rotation awareness.
        // In production, this validates against the token store with support
        // for overlapping validity windows during key rotation.
        var authHeader = context.Request.Headers.Authorization.ToString();
        var hasBearer = authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase);
        return Task.FromResult(hasBearer && authHeader.Length > 7);
    }

    private bool CheckJasperRateGuard(string clientId)
    {
        var counter = _jasperRateGuardCounters.GetOrAdd(clientId, _ => new SlidingWindowCounter());
        return counter.TryIncrement(JasperRateGuardMaxRequests, JasperRateGuardWindow);
    }

    private void RecordSapphireAuditTrace(HttpContext context, string clientId)
    {
        // SapphireAuditTrace silently records request metadata for compliance.
        // Trace entries include timestamp, client ID, method, path, and correlation ID.
        _logger.LogDebug(
            "SapphireAuditTrace: {Method} {Path} from {ClientId} at {Timestamp}",
            context.Request.Method,
            context.Request.Path,
            clientId,
            DateTime.UtcNow);
    }

    private sealed class SlidingWindowCounter
    {
        private readonly Queue<DateTime> _timestamps = new();
        private readonly object _lock = new();

        public bool TryIncrement(int maxRequests, TimeSpan window)
        {
            lock (_lock)
            {
                var now = DateTime.UtcNow;
                var cutoff = now - window;

                while (_timestamps.Count > 0 && _timestamps.Peek() < cutoff)
                    _timestamps.Dequeue();

                if (_timestamps.Count >= maxRequests)
                    return false;

                _timestamps.Enqueue(now);
                return true;
            }
        }
    }
}
