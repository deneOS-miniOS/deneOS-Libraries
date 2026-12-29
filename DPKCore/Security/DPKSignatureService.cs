using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Buffers.Binary;

namespace DPKCore.Security;

/// <summary>Verifies DPK signatures against keys provisioned by the system owner.</summary>
public static class DPKSignatureService
{
    public const string SignatureRelativePath = "meta/signature.json";
    public const string TrustedKeyStorePath = @"C:\DENEOS\sysconf\dpk-trusted-keys.json";
    private const string SignatureAlgorithm = "RSA-PSS-SHA256";
    private static readonly byte[] DomainSeparator = Encoding.UTF8.GetBytes("deneOS-DPK-SIGNATURE-V1\0");
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    private sealed class SignatureDocument
    {
        public string Algorithm { get; set; } = "";
        public string KeyId { get; set; } = "";
        public string Signature { get; set; } = "";
    }

    private sealed class TrustStoreDocument
    {
        public Dictionary<string, string> Keys { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Verifies meta/signature.json against the trusted public keys in the system trust store.
    /// Missing signatures, missing trust stores, and unknown keys all fail closed.
    /// </summary>
    public static void Verify(string packageRoot)
    {
        Verify(packageRoot, TrustedKeyStorePath);
    }

    /// <summary>Verifies a package using an explicit trust store path.</summary>
    public static void Verify(string packageRoot, string trustedKeyStorePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packageRoot);
        ArgumentException.ThrowIfNullOrWhiteSpace(trustedKeyStorePath);
        string signaturePath = Path.Combine(packageRoot, "meta", "signature.json");
        if (!File.Exists(signaturePath))
            throw new UnauthorizedAccessException("Unsigned DPK packages are not allowed.");
        if (!File.Exists(trustedKeyStorePath))
            throw new UnauthorizedAccessException($"DPK trust store is missing: {trustedKeyStorePath}");

        SignatureDocument signature = JsonSerializer.Deserialize<SignatureDocument>(File.ReadAllText(signaturePath), JsonOptions)
            ?? throw new InvalidDataException("Invalid DPK signature document.");
        if (!string.Equals(signature.Algorithm, SignatureAlgorithm, StringComparison.Ordinal))
            throw new InvalidDataException("Unsupported DPK signature algorithm.");

        TrustStoreDocument trustStore = JsonSerializer.Deserialize<TrustStoreDocument>(File.ReadAllText(trustedKeyStorePath), JsonOptions)
            ?? throw new InvalidDataException("Invalid DPK trust store.");
        if (!trustStore.Keys.TryGetValue(signature.KeyId, out string? publicKeyPem) || string.IsNullOrWhiteSpace(publicKeyPem))
            throw new UnauthorizedAccessException($"The DPK signing key is not trusted: {signature.KeyId}");

        using RSA rsa = RSA.Create();
        rsa.ImportFromPem(publicKeyPem);
        string actualKeyId = GetKeyId(rsa);
        if (!string.Equals(actualKeyId, signature.KeyId, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The trusted key ID does not match its public key.");

        byte[] signatureBytes;
        try
        {
            signatureBytes = Convert.FromBase64String(signature.Signature);
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException("The DPK signature is not valid Base64.", ex);
        }

        byte[] packageHash = ComputePackageHash(packageRoot);
        if (!rsa.VerifyHash(packageHash, signatureBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
            throw new UnauthorizedAccessException("The DPK signature is invalid or its contents have changed.");
    }

    /// <summary>Creates meta/signature.json using a caller-supplied RSA private key.</summary>
    public static void SignDirectory(string packageRoot, RSA signingKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packageRoot);
        ArgumentNullException.ThrowIfNull(signingKey);
        if (signingKey.KeySize < 3072)
            throw new ArgumentException("DPK signing keys must be at least 3072 bits.", nameof(signingKey));

        string metaDirectory = Path.Combine(packageRoot, "meta");
        string signaturePath = Path.Combine(metaDirectory, "signature.json");
        Directory.CreateDirectory(metaDirectory);
        if (File.Exists(signaturePath))
            File.Delete(signaturePath);

        byte[] packageHash = ComputePackageHash(packageRoot);
        var document = new SignatureDocument
        {
            Algorithm = SignatureAlgorithm,
            KeyId = GetKeyId(signingKey),
            Signature = Convert.ToBase64String(signingKey.SignHash(
                packageHash, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
        };
        File.WriteAllText(signaturePath, JsonSerializer.Serialize(document, JsonOptions));
    }

    /// <summary>Returns the SHA-256 fingerprint used as the trust store key ID.</summary>
    public static string GetKeyId(RSA rsa)
    {
        ArgumentNullException.ThrowIfNull(rsa);
        return Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()));
    }

    /// <summary>Computes a deterministic hash over all package files except the signature document.</summary>
    public static byte[] ComputePackageHash(string packageRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packageRoot);
        string root = Path.GetFullPath(packageRoot);
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(DomainSeparator);

        var files = Directory.GetFiles(root, "*", SearchOption.AllDirectories)
            .Select(path => new
            {
                FullPath = path,
                RelativePath = Path.GetRelativePath(root, path).Replace(Path.DirectorySeparatorChar, '/')
            })
            .Where(file => !string.Equals(file.RelativePath, SignatureRelativePath, StringComparison.OrdinalIgnoreCase))
            .OrderBy(file => file.RelativePath, StringComparer.Ordinal)
            .ToArray();
        byte[] length = new byte[sizeof(long)];

        foreach (var file in files)
        {
            byte[] pathBytes = Encoding.UTF8.GetBytes(file.RelativePath);
            byte[] content = File.ReadAllBytes(file.FullPath);

            BinaryPrimitives.WriteInt64LittleEndian(length, pathBytes.LongLength);
            hash.AppendData(length);
            hash.AppendData(pathBytes);
            BinaryPrimitives.WriteInt64LittleEndian(length, content.LongLength);
            hash.AppendData(length);
            hash.AppendData(content);
        }

        return hash.GetHashAndReset();
    }
}
