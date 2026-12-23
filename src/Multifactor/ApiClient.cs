using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Multifactor;

/// <summary>Options of one call.</summary>
public sealed record RequestOptions(string? IdempotencyKey = null);

/// <summary>How a client is made.</summary>
public sealed class ClientOptions
{
    /// <summary>The app's API key. Without it, MULTIFACTOR_API_KEY.</summary>
    public string? ApiKey { get; set; }

    /// <summary>The API's address, with or without its /v1. Without it, MULTIFACTOR_API_URL, else https://api.multifactor.com/v1.</summary>
    public string? BaseUrl { get; set; }

    /// <summary>How often a call that failed on the way, or was asked to wait, is sent again: 2 by default.</summary>
    public int MaxRetries { get; set; } = 2;

    /// <summary>How long one try may take: 60 seconds by default.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>The HttpClient the calls go through.</summary>
    public HttpClient? HttpClient { get; set; }
}

/// <summary>One call: its method, its path with its parameters in it, its query and body.</summary>
public sealed record RequestSpec(string Method, string Path, List<KeyValuePair<string, string>>? Query, object? Body, bool Idempotent);

/// <summary>
/// An API key as the SDK holds it. Every call sends <c>mf_&lt;id&gt;.&lt;sent half&gt;</c>
/// and nothing more: the kept half never leaves the developer's server, and a whole key is never sent.
/// </summary>
public sealed class ApiKey
{
    private static readonly System.Text.RegularExpressions.Regex Whole =
        new(@"^mf_([a-z2-7]{12})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})$");
    private static readonly System.Text.RegularExpressions.Regex SentPart =
        new(@"^mf_([a-z2-7]{12})\.([A-Za-z0-9_-]{43})$");

    /// <summary>The key's short id, safe to show.</summary>
    public string Id { get; }

    /// <summary>What every call sends: <c>mf_&lt;id&gt;.&lt;sent half&gt;</c>.</summary>
    public string Sent { get; }

    internal string? Kept { get; }

    private ApiKey(string id, string sent, string? kept)
    {
        Id = id;
        Sent = sent;
        Kept = kept;
    }

    /// <summary>Whether the SDK holds the whole key, which opens the app's secret.</summary>
    public bool HasKeptHalf => Kept is not null;

    /// <summary>Reads a key as given. The message never repeats the key.</summary>
    public static ApiKey Parse(string value)
    {
        var key = value.Trim();
        var whole = Whole.Match(key);
        if (whole.Success)
        {
            return new ApiKey(whole.Groups[1].Value, $"mf_{whole.Groups[1].Value}.{whole.Groups[2].Value}", whole.Groups[3].Value);
        }
        var sent = SentPart.Match(key);
        if (sent.Success)
        {
            return new ApiKey(sent.Groups[1].Value, $"mf_{sent.Groups[1].Value}.{sent.Groups[2].Value}", null);
        }
        throw new ArgumentException("That is not a Multifactor API key. A key starts with mf_; copy it again from the console's API keys page.");
    }

    public override string ToString() => $"mf_{Id}.…";
}

/// <summary>
/// An answer from the API that is not a success: the API's code, its sentence, and the code's entry
/// on the errors page. 402 and 429 add which limit, the count now, what is allowed, and
/// when it starts again; 429 also gives Retry-After.
/// </summary>
public class MultifactorException : Exception
{
    public int Status { get; }
    public string Code { get; }
    public string ApiMessage { get; }
    public string DocsUrl { get; }
    public string? Limit { get; }
    public long? Used { get; }
    public long? Allowed { get; }
    public string? ResetsAt { get; }
    public TimeSpan? RetryAfter { get; }

    /// <summary>The whole error object the API answered.</summary>
    public JsonObject Body { get; }

    internal MultifactorException(int status, JsonObject body, TimeSpan? retryAfter)
        : base($"{body["message"]} ({body["code"]}: {body["docs_url"]})")
    {
        Status = status;
        Body = body;
        Code = (string)body["code"]!;
        ApiMessage = (string)body["message"]!;
        DocsUrl = (string)body["docs_url"]!;
        Limit = body["limit"] is JsonValue limit && limit.TryGetValue(out string? text) ? text : null;
        Used = body["used"] is JsonValue used && used.TryGetValue(out long count) ? count : null;
        Allowed = body["allowed"] is JsonValue allowed && allowed.TryGetValue(out long most) ? most : null;
        ResetsAt = body["resets_at"] is JsonValue resets && resets.TryGetValue(out string? at) ? at : null;
        RetryAfter = retryAfter;
    }
}

/// <summary>The API could not be reached, or did not answer in time.</summary>
public class MultifactorConnectionException : Exception
{
    internal MultifactorConnectionException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>One page of a list call: its items and the cursor of the next.</summary>
public sealed class Page<T>
{
    private readonly Func<string, CancellationToken, Task<Page<T>>> _fetch;

    internal Page(List<T> data, string? nextCursor, Func<string, CancellationToken, Task<Page<T>>> fetch)
    {
        Data = data;
        NextCursor = nextCursor;
        _fetch = fetch;
    }

    public List<T> Data { get; }
    public string? NextCursor { get; }
    public bool HasNextPage => !string.IsNullOrEmpty(NextCursor);

    /// <summary>The next page; throws when this is the last.</summary>
    public Task<Page<T>> NextPageAsync(CancellationToken cancellationToken = default) =>
        HasNextPage ? _fetch(NextCursor!, cancellationToken) : throw new InvalidOperationException("This is the last page.");

    /// <summary>Every item of the list: this page's and every one after it.</summary>
    public async IAsyncEnumerable<T> AllAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var page = this;
        while (true)
        {
            foreach (var item in page.Data)
            {
                yield return item;
            }
            if (!page.HasNextPage)
            {
                yield break;
            }
            page = await page.NextPageAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}

/// <summary>
/// How every call reaches the API: JSON over
/// https://api.multifactor.com/v1 (or MULTIFACTOR_API_URL), the key's sent half as a bearer token and
/// never the kept half, a retry key on every call that makes something, long lists a page at a time,
/// and one error shape.
/// </summary>
public sealed class ApiClient
{
    /// <summary>The API's address. Each call's path carries its version.</summary>
    public const string DefaultApiUrl = "https://api.multifactor.com/v1";

    internal const string ErrorsPage = "https://multifactor.com/docs/api/errors";

    internal static readonly JsonSerializerOptions Json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly HttpClient _http;
    private readonly int _maxRetries;
    private readonly TimeSpan _timeout;

    public ApiClient(ClientOptions? options = null)
    {
        options ??= new ClientOptions();
        var key = options.ApiKey ?? Env("MULTIFACTOR_API_KEY")
            ?? throw new ArgumentException("No API key: pass ApiKey, or set MULTIFACTOR_API_KEY.");
        Key = ApiKey.Parse(key);
        BaseUrl = ApiOrigin(options.BaseUrl ?? Env("MULTIFACTOR_API_URL") ?? DefaultApiUrl);
        _http = options.HttpClient ?? new HttpClient { Timeout = Timeout.InfiniteTimeSpan };
        _maxRetries = options.MaxRetries;
        _timeout = options.Timeout;
    }

    /// <summary>The key as this client holds it.</summary>
    public ApiKey Key { get; }

    public string BaseUrl { get; }

    private static string? Env(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrEmpty(value) ? null : value;
    }

    /// <summary>The address calls are made under: without a trailing / or /v1.</summary>
    public static string ApiOrigin(string address)
    {
        var trimmed = address.TrimEnd('/');
        return trimmed.EndsWith("/v1", StringComparison.Ordinal) ? trimmed[..^3] : trimmed;
    }

    /// <summary>One path parameter, encoded.</summary>
    public static string Segment(string value) => Uri.EscapeDataString(value);

    internal static void AddQuery<T>(List<KeyValuePair<string, string>> query, string name, T? value)
    {
        if (value is null)
        {
            return;
        }
        var text = value switch
        {
            bool flag => flag ? "true" : "false",
            IFormattable formattable => formattable.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
            _ => value.ToString() ?? "",
        };
        query.Add(new KeyValuePair<string, string>(name, text));
    }

    /// <summary>One call, its answer read as T.</summary>
    public async Task<T> RequestAsync<T>(RequestSpec spec, RequestOptions? options, CancellationToken cancellationToken)
    {
        var text = await SendTextAsync(spec, options, cancellationToken).ConfigureAwait(false);
        return JsonSerializer.Deserialize<T>(text, Json)!;
    }

    /// <summary>One call that answers nothing.</summary>
    public async Task SendAsync(RequestSpec spec, RequestOptions? options, CancellationToken cancellationToken) =>
        await SendTextAsync(spec, options, cancellationToken).ConfigureAwait(false);

    /// <summary>The first page of a list call, and the way to its next.</summary>
    public async Task<Page<T>> ListAsync<T>(RequestSpec spec, RequestOptions? options, CancellationToken cancellationToken)
    {
        var text = await SendTextAsync(spec, options, cancellationToken).ConfigureAwait(false);
        var body = JsonNode.Parse(text)!.AsObject();
        var data = body["data"].Deserialize<List<T>>(Json) ?? new List<T>();
        var next = body["next_cursor"] is JsonValue cursor && cursor.TryGetValue(out string? after) ? after : null;
        return new Page<T>(data, next, (cursor, token) =>
        {
            var query = (spec.Query ?? new()).Where(pair => pair.Key != "cursor").ToList();
            query.Add(new KeyValuePair<string, string>("cursor", cursor));
            return ListAsync<T>(spec with { Query = query, Body = null, Idempotent = false }, options, token);
        });
    }

    private async Task<string> SendTextAsync(RequestSpec spec, RequestOptions? options, CancellationToken cancellationToken)
    {
        var retryKey = spec.Idempotent ? options?.IdempotencyKey ?? Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)) : null;
        var payload = spec.Body is null ? null : JsonSerializer.Serialize(spec.Body, spec.Body.GetType(), Json);
        var uri = BaseUrl + spec.Path + QueryString(spec.Query);
        // Safe to send again: a read, a removal, or a call with a retry key.
        var safe = spec.Method is "GET" or "DELETE" || retryKey is not null;
        for (var attempt = 0; ; attempt++)
        {
            using var request = new HttpRequestMessage(new HttpMethod(spec.Method), uri);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Key.Sent);
            request.Headers.UserAgent.ParseAdd($"multifactor-dotnet/{MultifactorBase.Version}");
            if (payload is not null)
            {
                request.Content = new StringContent(payload, Encoding.UTF8, "application/json");
            }
            if (retryKey is not null)
            {
                request.Headers.Add("Idempotency-Key", retryKey);
            }
            HttpResponseMessage response;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_timeout);
            try
            {
                response = await _http.SendAsync(request, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception error) when (error is HttpRequestException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
            {
                if (safe && attempt < _maxRetries)
                {
                    await Task.Delay(Backoff(attempt), cancellationToken).ConfigureAwait(false);
                    continue;
                }
                throw new MultifactorConnectionException($"Could not reach the Multifactor API at {BaseUrl}.", error);
            }
            using (response)
            {
                var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    return text;
                }
                var failure = ErrorFrom((int)response.StatusCode, text, response.Headers.RetryAfter);
                var wait = RetryWait(failure, safe, attempt);
                if (wait is null)
                {
                    throw failure;
                }
                await Task.Delay(wait.Value, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private TimeSpan? RetryWait(MultifactorException error, bool safe, int attempt)
    {
        if (attempt >= _maxRetries)
        {
            return null;
        }
        if (error.Status == 429)
        {
            // A refused call changed nothing, so it is always safe to send again, when the wait is
            // short enough to be worth it.
            var wait = error.RetryAfter ?? Backoff(attempt);
            return wait <= TimeSpan.FromSeconds(60) ? wait : null;
        }
        return safe && error.Status is 502 or 503 or 504 ? Backoff(attempt) : null;
    }

    internal static MultifactorException ErrorFrom(int status, string text, RetryConditionHeaderValue? retryAfter)
    {
        var wait = retryAfter?.Delta ?? (retryAfter?.Date is { } date ? date - DateTimeOffset.UtcNow : null);
        try
        {
            if (JsonNode.Parse(text) is JsonObject outer && outer["error"] is JsonObject inner
                && inner["code"] is JsonValue code && code.TryGetValue(out string? codeText)
                && inner["message"] is JsonValue message && message.TryGetValue(out string? _))
            {
                var body = inner.DeepClone().AsObject();
                if (body["docs_url"] is not JsonValue)
                {
                    body["docs_url"] = $"{ErrorsPage}#{codeText}";
                }
                return new MultifactorException(status, body, wait);
            }
        }
        catch (JsonException)
        {
            // Not the API's shape: below.
        }
        // One IP address that calls too often is refused before the API, which can then add no code.
        var limited = status == 429;
        return new MultifactorException(status, new JsonObject
        {
            ["code"] = limited ? "rate_limited" : $"http_{status}",
            ["message"] = $"The API answered {status} without an error of its own.",
            ["docs_url"] = limited ? $"{ErrorsPage}#rate_limited" : ErrorsPage,
        }, wait);
    }

    private static string QueryString(List<KeyValuePair<string, string>>? query)
    {
        if (query is null || query.Count == 0)
        {
            return "";
        }
        return "?" + string.Join("&", query.Select(pair => $"{Uri.EscapeDataString(pair.Key)}={Uri.EscapeDataString(pair.Value)}"));
    }

    private static TimeSpan Backoff(int attempt)
    {
        var baseMs = Math.Min(8_000, 500 << Math.Min(attempt, 4));
        return TimeSpan.FromMilliseconds(baseMs / 2 + Random.Shared.NextDouble() * baseMs / 2);
    }
}
