using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.IO.Compression;
using DPKCore.Installer;
using DPKCore.Models;

namespace DPKCore.Repository;

public sealed class DpkRepositoryClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly HttpClient httpClient;
    private readonly bool ownsHttpClient;
    private readonly Uri indexUri;
    private readonly DPKInstaller installer;

    public DpkRepositoryClient(Uri indexUri, DPKInstaller? installer = null, HttpClient? httpClient = null)
    {
        ArgumentNullException.ThrowIfNull(indexUri);
        if (!string.Equals(indexUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("The DPK repository index must use HTTPS.", nameof(indexUri));

        this.indexUri = indexUri;
        this.installer = installer ?? new DPKInstaller();
        ownsHttpClient = httpClient is null;
        this.httpClient = httpClient ?? new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(30)
        };
    }

    public void Dispose()
    {
        if (ownsHttpClient)
            httpClient.Dispose();
    }

    public async Task<DpkRepositoryIndex> GetIndexAsync(CancellationToken cancellationToken = default)
    {
        using HttpResponseMessage response = await httpClient.GetAsync(indexUri, cancellationToken);
        response.EnsureSuccessStatusCode();
        EnsureHttpsResponse(response);

        DpkRepositoryIndex index = await response.Content.ReadFromJsonAsync<DpkRepositoryIndex>(JsonOptions, cancellationToken)
            ?? throw new InvalidDataException("The DPK repository index is empty.");
        ValidateIndex(index);
        return index;
    }

    public async Task<Manifest> InstallAsync(
        string packageName,
        string version,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(packageName))
            throw new ArgumentException("Package name is required.", nameof(packageName));
        if (string.IsNullOrWhiteSpace(version))
            throw new ArgumentException("Package version is required.", nameof(version));

        DpkRepositoryIndex index = await GetIndexAsync(cancellationToken);
        DpkRepositoryPackage package = index.Packages
            .Where(item => string.Equals(item.Name, packageName, StringComparison.OrdinalIgnoreCase))
            .Where(item => string.Equals(item.Version, version, StringComparison.OrdinalIgnoreCase))
            .SingleOrDefault()
            ?? throw new KeyNotFoundException($"Package '{packageName}' version '{version}' was not found.");

        if (!index.Keys.Keys.Any(keyId => string.Equals(keyId, package.KeyId, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException($"The repository does not publish the signing key for '{package.Name}' {package.Version}.");

        Uri packageUri = ResolveHttpsUri(package.Url);
        string temporaryDirectory = Path.Combine(Path.GetTempPath(), "dpkrepo_" + Guid.NewGuid().ToString("N"));
        string packagePath = Path.Combine(temporaryDirectory, "package.dpk");
        Directory.CreateDirectory(temporaryDirectory);

        try
        {
            await DownloadAndVerifyAsync(packageUri, package.Sha256, packagePath, cancellationToken);
            ValidatePackageEnvelope(packagePath, package);
            return installer.Install(packagePath, silent: true);
        }
        finally
        {
            try
            {
                if (Directory.Exists(temporaryDirectory))
                    Directory.Delete(temporaryDirectory, recursive: true);
            }
            catch
            {
            }
        }
    }

    private static void ValidatePackageEnvelope(string packagePath, DpkRepositoryPackage package)
    {
        using ZipArchive archive = ZipFile.OpenRead(packagePath);
        ZipArchiveEntry manifestEntry = archive.GetEntry("meta/manifest.json")
            ?? throw new InvalidDataException("The repository DPK has no meta/manifest.json.");
        using Stream manifestStream = manifestEntry.Open();
        Manifest manifest = JsonSerializer.Deserialize<Manifest>(manifestStream, JsonOptions)
            ?? throw new InvalidDataException("The repository DPK manifest is invalid.");
        if (!string.Equals(manifest.Name, package.Name, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(manifest.Version, package.Version, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The DPK manifest does not match the repository package name and version.");

        ZipArchiveEntry signatureEntry = archive.GetEntry("meta/signature.json")
            ?? throw new InvalidDataException("The repository DPK has no meta/signature.json.");
        using Stream signatureStream = signatureEntry.Open();
        using JsonDocument signature = JsonDocument.Parse(signatureStream);
        string? keyId = GetStringProperty(signature.RootElement, "keyId");
        string? algorithm = GetStringProperty(signature.RootElement, "algorithm");
        if (!string.Equals(algorithm, "RSA-PSS-SHA256", StringComparison.Ordinal) ||
            !string.Equals(keyId, package.KeyId, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The DPK signer does not match the repository index.");
    }

    private static string? GetStringProperty(JsonElement element, string propertyName)
    {
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (string.Equals(property.Name, propertyName, StringComparison.OrdinalIgnoreCase) &&
                property.Value.ValueKind == JsonValueKind.String)
                return property.Value.GetString();
        }
        return null;
    }

    private async Task DownloadAndVerifyAsync(Uri packageUri, string expectedSha256, string destination, CancellationToken cancellationToken)
    {
        if (!TryParseSha256(expectedSha256, out byte[] expectedHash))
            throw new InvalidDataException("The package SHA-256 in the repository index is invalid.");

        using HttpResponseMessage response = await httpClient.GetAsync(packageUri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();
        EnsureHttpsResponse(response);
        if (response.Content.Headers.ContentLength is long length && length > 250L * 1024 * 1024)
            throw new InvalidDataException("The DPK exceeds the 250 MB repository package limit.");
        await using Stream source = await response.Content.ReadAsStreamAsync(cancellationToken);
        await using FileStream target = new(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        byte[] buffer = new byte[81920];
        int read;
        while ((read = await source.ReadAsync(buffer, cancellationToken)) > 0)
        {
            if (target.Length + read > 250L * 1024 * 1024)
                throw new InvalidDataException("The DPK exceeds the 250 MB repository package limit.");
            await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            hash.AppendData(buffer, 0, read);
        }

        byte[] actualHash = hash.GetHashAndReset();
        if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
            throw new InvalidDataException("The downloaded DPK hash does not match the repository index.");
    }

    private Uri ResolveHttpsUri(string value)
    {
        if (!Uri.TryCreate(indexUri, value, out Uri? result) ||
            !string.Equals(result.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The repository contains a non-HTTPS package URL.");
        return result;
    }

    private static void ValidateIndex(DpkRepositoryIndex index)
    {
        if (index.SchemaVersion != 1)
            throw new InvalidDataException($"Unsupported DPK repository index schema: {index.SchemaVersion}.");
        if (index.Packages == null)
            throw new InvalidDataException("The DPK repository index has no package list.");
        if (index.Keys == null)
            throw new InvalidDataException("The DPK repository index has no signing key list.");

        foreach ((string keyId, string publicKeyPem) in index.Keys)
        {
            if (string.IsNullOrWhiteSpace(keyId) || string.IsNullOrWhiteSpace(publicKeyPem))
                throw new InvalidDataException("The DPK repository index contains an incomplete signing key.");

            try
            {
                using RSA rsa = RSA.Create();
                rsa.ImportFromPem(publicKeyPem);
                if (!string.Equals(DPKCore.Security.DPKSignatureService.GetKeyId(rsa), keyId, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("A repository signing key does not match its key ID.");
            }
            catch (CryptographicException exception)
            {
                throw new InvalidDataException("The repository contains an invalid public signing key.", exception);
            }
        }

        HashSet<string> packageVersions = new(StringComparer.OrdinalIgnoreCase);
        foreach (DpkRepositoryPackage package in index.Packages)
        {
            if (string.IsNullOrWhiteSpace(package.Name) || string.IsNullOrWhiteSpace(package.Version) ||
                string.IsNullOrWhiteSpace(package.Url) || string.IsNullOrWhiteSpace(package.Sha256) ||
                string.IsNullOrWhiteSpace(package.KeyId))
                throw new InvalidDataException("The DPK repository index contains an incomplete package entry.");
            if (!TryParseSha256(package.Sha256, out _))
                throw new InvalidDataException($"The package SHA-256 is invalid: {package.Name} {package.Version}.");
            if (!packageVersions.Add(package.Name + "\0" + package.Version))
                throw new InvalidDataException($"The repository index contains a duplicate package version: {package.Name} {package.Version}.");
        }
    }

    private static void EnsureHttpsResponse(HttpResponseMessage response)
    {
        if (response.RequestMessage?.RequestUri is not Uri finalUri ||
            !string.Equals(finalUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The DPK repository redirected to a non-HTTPS URL.");
    }

    private static bool TryParseSha256(string value, out byte[] hash)
    {
        hash = [];
        if (value.Length != SHA256.HashSizeInBytes * 2)
            return false;

        try
        {
            hash = Convert.FromHexString(value);
            return hash.Length == SHA256.HashSizeInBytes;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
