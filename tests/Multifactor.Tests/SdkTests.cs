using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Xunit;

namespace Multifactor.Tests;

/// <summary>The package's own facts: no public-key code, Standard Webhooks' published vector, and the install line.</summary>
public class SdkTests
{
    private static string Package => Path.Combine(SharedCasesTests.Sdks, "csharp");

    // .NET's public-key types, and the usual packages that do the same.
    private static readonly Regex PublicKey = new(
        @"\b(RSA|RSACryptoServiceProvider|ECDsa|ECDiffieHellman|DSA|ECCurve|MLKem|MLDsa|SlhDsa|CompositeMLDsa|X509Certificate2?|AsymmetricAlgorithm)\b|using\s+(Org\.BouncyCastle|NSec|Sodium)");

    // A secret-named value compared with == or Equals against anything but a literal.
    private static readonly Regex Plain = new(
        @"\b(\w*(?:[Ss]ecret|[Mm]ac|[Ss]ignature|[Tt]oken|[Kk]ey|[Hh]alf|[Ff]ingerprint|[Vv]erifier)\w*)\s*(?:==|!=|\.Equals\()(?>\s*)(?![""\d]|null\b)");

    private static List<string> PlainComparisons(string source) =>
        Plain.Matches(source).Where(m => !Regex.IsMatch(m.Groups[1].Value, "(?i)(version|id|ids|length|bytes|name|kind|count)$")).Select(m => m.Value).ToList();

    [Fact]
    public void TheCheckFindsAPlantedUseAndComparison()
    {
        Assert.Matches(PublicKey, "using var key = ECDsa.Create();");
        Assert.Matches(PublicKey, "using Org.BouncyCastle.Crypto;");
        Assert.Single(PlainComparisons("if (expectedMac == mac) {"));
        Assert.Empty(PlainComparisons("if (secretVersion != currentVersion) {"));
        Assert.Empty(PlainComparisons("if (key == null) {"));
    }

    [Fact]
    public void NoFileUsesAPublicKeyFunctionOrComparesASecretPlainly()
    {
        var sources = Directory.GetFiles(Path.Combine(Package, "src", "Multifactor"), "*.cs", SearchOption.AllDirectories)
            .Where(path => !path.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}")).ToList();
        Assert.NotEmpty(sources);
        foreach (var path in sources)
        {
            var source = File.ReadAllText(path);
            Assert.False(PublicKey.IsMatch(source), $"{path} uses public-key code");
            Assert.Empty(PlainComparisons(source));
        }
    }

    [Fact]
    public void StandardWebhooksPublishedVector()
    {
        foreach (var v in JsonNode.Parse(File.ReadAllText(Path.Combine(SharedCasesTests.Sdks, "standard-webhooks-vectors.json")))!["vectors"]!.AsArray())
        {
            string Text(string name) => v![name]!.GetValue<string>();
            var at = long.Parse(Text("timestamp"));
            var headers = new Dictionary<string, string>
            {
                ["Webhook-Id"] = Text("id"),
                ["Webhook-Timestamp"] = Text("timestamp"),
                ["Webhook-Signature"] = Text("signature"),
            };
            var (body, secret) = (Text("body"), Text("secret"));
            Webhooks.Verify(body, headers, at + 10, secret);
            Webhooks.Verify(body, headers, at + 300, secret);
            Assert.Equal("too_old", Assert.Throws<WebhookVerificationException>(() => Webhooks.Verify(body, headers, at + 301, secret)).Code);
            Assert.Equal("too_old", Assert.Throws<WebhookVerificationException>(() => Webhooks.Verify(body, headers, at - 301, secret)).Code);
            Assert.Equal("mismatch", Assert.Throws<WebhookVerificationException>(() => Webhooks.Verify(body + " ", headers, at, secret)).Code);
            Assert.Equal("mismatch", Assert.Throws<WebhookVerificationException>(() => Webhooks.Verify(body, headers, at, "whsec_" + new string('A', 32))).Code);
        }
        Assert.Equal("malformed", Assert.Throws<WebhookVerificationException>(() => Webhooks.Verify("{}", new Dictionary<string, string>(), "whsec_x")).Code);
    }

    [Fact]
    public void ThePackage()
    {
        Assert.Equal("dotnet add package Multifactor", File.ReadLines(Path.Combine(Package, "README.md")).First());
        var project = File.ReadAllText(Path.Combine(Package, "src", "Multifactor", "Multifactor.csproj"));
        Assert.Contains("<PackageId>Multifactor</PackageId>", project);
        Assert.Contains("dotnet add package Multifactor", project);
        Assert.Contains("<TargetFramework>net10.0</TargetFramework>", project);
        var version = File.ReadAllText(Path.Combine(SharedCasesTests.Sdks, "VERSION")).Trim();
        Assert.Equal(version, MultifactorBase.Version);
        Assert.Contains($"<Version>{version}</Version>", project);
    }
}
