using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Playwright;
using Xunit;

namespace Multifactor.Tests;

/// <summary>
/// The SDK against the real API, on the stack that sdks/test-stack.mjs boots:
/// MULTIFACTOR_TEST_API_URL and MULTIFACTOR_TEST_API_KEY. No mocks: every request reaches the real
/// API Worker and a real Postgres. Without the stack, each test is skipped, and says why.
/// </summary>
public class ApiTests
{
    private static readonly string? Url = Environment.GetEnvironmentVariable("MULTIFACTOR_TEST_API_URL");
    private static readonly string? Key = Environment.GetEnvironmentVariable("MULTIFACTOR_TEST_API_KEY");
    private static readonly string? Account = Environment.GetEnvironmentVariable("MULTIFACTOR_TEST_ACCOUNT");
    private const string ErrorsPage = "https://multifactor.com/docs/api/errors";

    private static readonly Dictionary<string, string> Ids = new()
    {
        ["service_id"] = "svc_" + new string('0', 32),
        ["portal_id"] = "prt_000000000000",
        ["account_id"] = "acc_000000000000",
        ["session_id"] = "ses_000000000000",
        ["endpoint_id"] = "we_000000000000",
        ["event_id"] = "evt_000000000000",
        ["delivery_id"] = "wd_000000000000",
    };

    private static bool Set(string name) => !string.IsNullOrEmpty(Environment.GetEnvironmentVariable(name));

    /// <summary>A skip, unless MULTIFACTOR_TEST_NO_SKIPS is set: then every test must run.</summary>
    private static void SkipBecause(string message)
    {
        if (Set("MULTIFACTOR_TEST_NO_SKIPS"))
        {
            Assert.Fail($"{message}: MULTIFACTOR_TEST_NO_SKIPS is set, so every test runs");
        }
        throw new SkipException(message);
    }

    /// <summary>
    /// The test stack's values (npm run sdks:test-stack). Its address and key must be there in CI,
    /// where the job starts the stack. A value it gives only once another part has landed (a
    /// connected account, the webhook inbox) skips the test.
    /// </summary>
    private static void Need(params string[] names)
    {
        var missing = names.Where(name => !Set(name)).ToList();
        if (missing.Count == 0)
        {
            return;
        }
        var message = $"needs {string.Join(", ", missing)} from the test stack (npm run sdks:test-stack)";
        if (Set("CI") && missing.Any(name => name is "MULTIFACTOR_TEST_API_URL" or "MULTIFACTOR_TEST_API_KEY"))
        {
            Assert.Fail($"{message}: the job starts the stack");
        }
        SkipBecause(message);
    }

    /// <summary>A call to a route this branch may not serve yet: not_implemented skips.</summary>
    private static async Task<T> Built<T>(string route, Func<Task<T>> call)
    {
        try
        {
            return await call();
        }
        catch (MultifactorException error) when (error.Code == "not_implemented")
        {
            SkipBecause($"{route} answers not_implemented on this branch");
            throw;
        }
    }

    private static MultifactorClient Sdk(string key, int maxRetries = 0) => new(new ClientOptions { ApiKey = key, BaseUrl = Url, MaxRetries = maxRetries });

    /// <summary>A client whose session starts wait out the API's limit on new sessions a minute (5 per
    /// account), as the SDK does by default (Retry-After): the job runs this suite once per .NET, back
    /// to back, on the stack's one account.</summary>
    private static MultifactorClient SessionsSdk() => Sdk(Key!, 2);

    [SkippableFact]
    public async Task EveryCallReachesItsRouteAndEveryRefusalHasTheOneErrorShape()
    {
        Need("MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY");
        var multifactor = Sdk(Key!);
        foreach (var call in Calls.All)
        {
            try
            {
                await call.Invoke(multifactor, name => Ids[name]);
            }
            catch (MultifactorException error)
            {
                Assert.NotEqual("There is no such call.", error.ApiMessage);
                Assert.Equal($"{ErrorsPage}#{error.Code}", error.DocsUrl);
            }
        }
    }

    [SkippableFact]
    public async Task AListComesAPageAtATime()
    {
        Need("MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY");
        var multifactor = Sdk(Key!);
        // The stack's own catalog of services, which every page of one list reads.
        var whole = (await multifactor.Services.ListAsync(new ServicesListParams { Limit = 100 })).Data.Select(service => service.Id).ToList();
        Assert.True(whole.Count >= 2, "the stack lists at least two services: two pages of one");
        var first = await multifactor.Services.ListAsync(new ServicesListParams { Limit = 1 });
        Assert.Single(first.Data);
        Assert.True(first.HasNextPage);
        var ids = new List<string>();
        await foreach (var service in first.AllAsync())
        {
            ids.Add(service.Id);
        }
        Assert.Equal(whole, ids.Take(whole.Count));
        Assert.Equal(ids.Count, ids.Distinct().Count());
    }

    [SkippableFact]
    public async Task TheSameRetryKeyGivesTheSameAnswer()
    {
        Need("MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY");
        var multifactor = Sdk(Key!);
        var retry = new RequestOptions(Guid.NewGuid().ToString());
        var body = new CreateWebhookEndpoint { Url = $"https://retry-{Guid.NewGuid():N}.example.com/hooks" };
        var first = await Built("POST /v1/webhook_endpoints", () => multifactor.WebhookEndpoints.CreateAsync(body, retry));
        var again = await multifactor.WebhookEndpoints.CreateAsync(body, retry);
        var other = await multifactor.WebhookEndpoints.CreateAsync(body);
        try
        {
            Assert.Equal(first.Id, again.Id);
            Assert.NotEqual(first.Id, other.Id);
        }
        finally
        {
            await multifactor.WebhookEndpoints.DeleteAsync(first.Id);
            await multifactor.WebhookEndpoints.DeleteAsync(other.Id);
        }
    }

    [SkippableFact]
    public async Task AnUnknownIdIsAnErrorWithTheApisCodeSentenceAndDocsLink()
    {
        Need("MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY");
        var error = await Assert.ThrowsAsync<MultifactorException>(() => Sdk(Key!).Services.GetAsync(Ids["service_id"]));
        Assert.Equal((404, "not_found"), (error.Status, error.Code));
        Assert.Equal($"{ErrorsPage}#not_found", error.DocsUrl);
        Assert.Contains($"(not_found: {ErrorsPage}#not_found)", error.Message);
    }

    [SkippableFact]
    public async Task AKeyOurApiNeverMadeIsUnauthorized()
    {
        Need("MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY");
        string Half() => Crypto.ToBase64Url(RandomNumberGenerator.GetBytes(32));
        var keyId = new string(RandomNumberGenerator.GetBytes(12).Select(b => "abcdefghijklmnopqrstuvwxyz234567"[b % 32]).ToArray());
        var stranger = Sdk($"mf_{keyId}.{Half()}.{Half()}");
        var error = await Assert.ThrowsAsync<MultifactorException>(() => stranger.Services.ListAsync());
        Assert.Equal((401, "unauthorized"), (error.Status, error.Code));
    }

    [SkippableFact]
    public async Task ACallThatCloudflareRefusesForItsIpAddressIsRateLimitedToo()
    {
        Need("MULTIFACTOR_TEST_API_KEY", "MULTIFACTOR_TEST_LIMITED_URL");
        var limited = new MultifactorClient(new ClientOptions { ApiKey = Key, BaseUrl = Environment.GetEnvironmentVariable("MULTIFACTOR_TEST_LIMITED_URL"), MaxRetries = 0 });
        var error = await Assert.ThrowsAsync<MultifactorException>(() => limited.Services.ListAsync());
        Assert.Equal((429, "rate_limited"), (error.Status, error.Code));
        Assert.Equal($"{ErrorsPage}#rate_limited", error.DocsUrl);
        Assert.Equal(TimeSpan.FromSeconds(60), error.RetryAfter);
    }

    [SkippableFact]
    public async Task APortalIsMadeWithItsHalvesByTheSdkAlone()
    {
        Need("MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY");
        var multifactor = Sdk(Key!);
        var portal = await Built("POST /v1/portals", () => multifactor.Portals.CreateAsync(new CreatePortal { Purpose = "connect", Access = "read_only" }));
        Assert.StartsWith("prt_", portal.Id);
        Assert.Equal(43, portal.PageHalf!.Length);
        await multifactor.Portals.CancelAsync(portal.Id);
    }

    // Each session test ends its session however it ends, so none is left running on the stack's
    // one account. Ending an ended session changes nothing.

    [SkippableFact]
    public async Task ASessionStartsFromTheSdkAlone()
    {
        Need("MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY");
        Need("MULTIFACTOR_TEST_ACCOUNT");
        var multifactor = SessionsSdk();
        var session = await Built("POST /v1/sessions", () => multifactor.Sessions.StartAsync(new StartSession { Account = Account! }));
        try
        {
            Assert.StartsWith("ses_", session.Id);
            Assert.Equal(64, session.Key.Length);
            Assert.Equal(new KeyValuePair<string, string>("x-multifactor-session-key", session.Key), session.Header);
            Assert.DoesNotContain(session.Key, JsonSerializer.Serialize(session));
            Assert.Equal("ended", (await session.EndAsync()).Status);
        }
        finally
        {
            await session.EndAsync();
        }
    }

    /// <summary>Chromium that reaches the session's host at the stack's session site, never the real one.</summary>
    private static Task<IBrowser> BrowserFor(IPlaywright playwright, StartedSession session) =>
        playwright.Chromium.LaunchAsync(new()
        {
            Args = new[] { $"--host-resolver-rules=MAP {session.Host} {Environment.GetEnvironmentVariable("MULTIFACTOR_TEST_SESSION_SITE")}" },
        });

    [SkippableFact]
    public async Task AttachSetsTheCookieOpensTheAddressAndClosingTheBrowserEndsTheSession()
    {
        Need("MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY");
        Need("MULTIFACTOR_TEST_ACCOUNT", "MULTIFACTOR_TEST_SESSION_SITE");
        var multifactor = SessionsSdk();
        var session = await Built("POST /v1/sessions", () => multifactor.Sessions.StartAsync(new StartSession { Account = Account! }));
        try
        {
            using var playwright = await Playwright.CreateAsync();
            var browser = await BrowserFor(playwright, session);
            var context = await browser.NewContextAsync(new() { IgnoreHTTPSErrors = true });
            await session.AttachAsync(await context.NewPageAsync());
            var cookie = (await context.CookiesAsync(new[] { $"https://{session.Host}/" })).Single(c => c.Name == StartedSession.CookieName);
            Assert.Equal(session.Key, cookie.Value);
            Assert.True(cookie.Secure && cookie.HttpOnly);
            Assert.Equal("/", cookie.Path);
            await browser.CloseAsync();
            Assert.Equal("ended", (await session.RefreshAsync()).Status);
        }
        finally
        {
            await session.EndAsync();
        }
    }

    [SkippableFact]
    public async Task ASessionSomeoneElseClaimedEndsWithTheirIpAddressAndBrowser()
    {
        Need("MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY");
        Need("MULTIFACTOR_TEST_ACCOUNT", "MULTIFACTOR_TEST_SESSION_SITE");
        var session = await Built("POST /v1/sessions", () => SessionsSdk().Sessions.StartAsync(new StartSession { Account = Account! }));
        try
        {
            using var playwright = await Playwright.CreateAsync();
            var browser = await BrowserFor(playwright, session);
            await session.AttachAsync(await (await browser.NewContextAsync(new() { IgnoreHTTPSErrors = true })).NewPageAsync());
            var second = await (await browser.NewContextAsync(new() { IgnoreHTTPSErrors = true })).NewPageAsync();
            var claimed = await Assert.ThrowsAsync<SessionClaimedException>(() => session.AttachAsync(second));
            Assert.False(string.IsNullOrEmpty(claimed.Ip));
            Assert.False(string.IsNullOrEmpty(claimed.Browser));
            await browser.CloseAsync();
            Assert.Equal("ended", (await session.RefreshAsync()).Status);
        }
        finally
        {
            await session.EndAsync();
        }
    }

    [SkippableFact]
    public async Task AWebhookFromTheRealSenderIsAcceptedAndRefusedOnceMoreThanFiveMinutesOld()
    {
        Need("MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY");
        Need("MULTIFACTOR_TEST_WEBHOOK_URL", "MULTIFACTOR_TEST_WEBHOOK_INBOX");
        var multifactor = Sdk(Key!);
        var hookUrl = Environment.GetEnvironmentVariable("MULTIFACTOR_TEST_WEBHOOK_URL")!;
        var inbox = Environment.GetEnvironmentVariable("MULTIFACTOR_TEST_WEBHOOK_INBOX")!;
        var endpoint = await Built("POST /v1/webhook_endpoints", () => multifactor.WebhookEndpoints.CreateAsync(new CreateWebhookEndpoint { Url = hookUrl }));
        try
        {
            var delivery = await multifactor.WebhookEndpoints.TestAsync(endpoint.Id);
            using var http = new HttpClient();
            JsonElement? found = null;
            for (var i = 0; i < 60 && found is null; i++)
            {
                using var items = JsonDocument.Parse(await http.GetStringAsync(inbox));
                foreach (var item in items.RootElement.EnumerateArray())
                {
                    if (item.GetProperty("body").GetString()!.Contains(delivery.Event))
                    {
                        found = item.Clone();
                    }
                }
                if (found is null)
                {
                    await Task.Delay(1000);
                }
            }
            Assert.True(found is not null, "the stack's sender delivered nothing");
            var headers = found!.Value.GetProperty("headers").EnumerateObject()
                .Select(header => new KeyValuePair<string, string>(header.Name, header.Value.GetString() ?? "")).ToList();
            var body = found.Value.GetProperty("body").GetString()!;
            var at = long.Parse(headers.First(header => header.Key.Equals("webhook-timestamp", StringComparison.OrdinalIgnoreCase)).Value);
            Assert.Equal(delivery.Event, Webhooks.Verify(body, headers, at + 1, endpoint.Secret).Id);
            var old = Assert.Throws<WebhookVerificationException>(() => Webhooks.Verify(body, headers, at + 301, endpoint.Secret));
            Assert.Equal("too_old", old.Code);
        }
        finally
        {
            await multifactor.WebhookEndpoints.DeleteAsync(endpoint.Id);
        }
    }
}
