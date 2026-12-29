using DPKCore.Models;
using DPKCore.Security;
using System;
using System.IO;
using System.IO.Compression;
using System.Text.Json;
using System.Collections.Concurrent;

namespace DPKCore.Installer
{
    public class DPKInstaller
    {
        private static readonly ConcurrentDictionary<string, object> InstallLocks = new(StringComparer.OrdinalIgnoreCase);
        private static readonly JsonSerializerOptions ManifestJsonOptions = new(JsonSerializerDefaults.Web)
        {
            PropertyNameCaseInsensitive = true
        };
        private readonly string trustedKeyStorePath;

        public DPKInstaller(string? trustedKeyStorePath = null)
        {
            this.trustedKeyStorePath = string.IsNullOrWhiteSpace(trustedKeyStorePath)
                ? DPKSignatureService.TrustedKeyStorePath
                : trustedKeyStorePath;
        }

        public Manifest Install(string dpkPath, bool silent = false)
        {
            if (string.IsNullOrWhiteSpace(dpkPath))
                throw new ArgumentException("DPK path is empty.");

            if (!File.Exists(dpkPath))
                throw new FileNotFoundException("DPK not found.", dpkPath);

            string tempPath = Path.Combine(
                Path.GetTempPath(),
                "dpkcore_" + Guid.NewGuid().ToString("N")
            );

            try
            {
                Directory.CreateDirectory(tempPath);

                ExtractPackageArchive(dpkPath, tempPath);

                // Load manifest
                string manifestPath = Path.Combine(tempPath, "meta", "manifest.json");

                if (!File.Exists(manifestPath))
                    throw new Exception("Manifest missing in DPK.");

                var manifest = JsonSerializer.Deserialize<Manifest>(
                    File.ReadAllText(manifestPath), ManifestJsonOptions
                );

                if (manifest == null)
                    throw new Exception("Invalid manifest.");

                ValidatePackageName(manifest.Name);

                // Signed packages are required. The trust store is provisioned by the system owner.
                DPKSignatureService.Verify(tempPath, trustedKeyStorePath);

                // VALIDACIÓN DE PERMISOS
                PermissionChecker.Require(manifest, PermissionChecker.SYSTEM_UI);

                // Install path
                string installPath = Path.Combine(PathValidator.SOFTWARE_ROOT, manifest.Name);

                // Validación de ruta (software)
                PathValidator.ValidateWrite(installPath, "software");

                string stagePath = Path.Combine(PathValidator.SOFTWARE_ROOT, $".deneos-stage-{Guid.NewGuid():N}");
                string backupPath = Path.Combine(PathValidator.SOFTWARE_ROOT, $".deneos-backup-{Guid.NewGuid():N}");
                PathValidator.ValidateWrite(stagePath, "software");
                PathValidator.ValidateWrite(backupPath, "software");
                Directory.CreateDirectory(stagePath);

                try
                {
                    // Copy only payload files. Metadata is never installed with the app.
                    foreach (string file in Directory.GetFiles(tempPath, "*", SearchOption.AllDirectories))
                    {
                        string relative = Path.GetRelativePath(tempPath, file);
                        string metaPrefix = "meta" + Path.DirectorySeparatorChar;
                        if (relative.Equals("meta", StringComparison.OrdinalIgnoreCase) ||
                            relative.StartsWith(metaPrefix, StringComparison.OrdinalIgnoreCase))
                            continue;

                        string dest = Path.Combine(stagePath, relative);
                        string destDir = Path.GetDirectoryName(dest)!;
                        PathValidator.ValidateWrite(destDir, "software");
                        Directory.CreateDirectory(destDir);
                        File.Copy(file, dest, true);
                    }

                    // Build the complete replacement before touching the installed version.
                    lock (InstallLocks.GetOrAdd(installPath, static _ => new object()))
                    {
                        bool hadPreviousInstall = Directory.Exists(installPath);
                        if (File.Exists(installPath))
                            throw new IOException($"Install destination is a file: {installPath}");

                        try
                        {
                            if (hadPreviousInstall)
                                Directory.Move(installPath, backupPath);

                            Directory.Move(stagePath, installPath);
                        }
                        catch
                        {
                            if (hadPreviousInstall && !Directory.Exists(installPath) && Directory.Exists(backupPath))
                                Directory.Move(backupPath, installPath);
                            throw;
                        }

                        if (Directory.Exists(backupPath))
                            Directory.Delete(backupPath, true);
                    }
                }
                finally
                {
                    if (Directory.Exists(stagePath))
                        Directory.Delete(stagePath, true);
                }

                if (!silent)
                {
                    Console.WriteLine($"Installed: {manifest.Name} v{manifest.Version}");
                }

                return manifest;
            }
            finally
            {
                // cleanup
                try
                {
                    if (Directory.Exists(tempPath))
                        Directory.Delete(tempPath, true);
                }
                catch
                {
                    // ignore
                }
            }
        }

        private static void ValidatePackageName(string name)
        {
            if (string.IsNullOrWhiteSpace(name) || name != name.Trim() || name is "." or ".." ||
                Path.IsPathRooted(name) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
                name.Contains(Path.DirectorySeparatorChar) || name.Contains(Path.AltDirectorySeparatorChar) ||
                name.Contains(':'))
                throw new InvalidDataException("Manifest package name must be a single safe directory name.");
        }

        private static void ExtractPackageArchive(string dpkPath, string destinationRoot)
        {
            string root = Path.GetFullPath(destinationRoot);
            using ZipArchive archive = ZipFile.OpenRead(dpkPath);

            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                string entryName = entry.FullName.Replace('/', Path.DirectorySeparatorChar);
                if (string.IsNullOrWhiteSpace(entryName) || Path.IsPathRooted(entryName))
                    throw new InvalidDataException("DPK contains an invalid archive path.");

                string destination = Path.GetFullPath(Path.Combine(root, entryName));
                if (!PathValidator.IsInside(root, destination))
                    throw new InvalidDataException("DPK contains a path traversal entry.");

                bool isDirectory = entry.FullName.EndsWith("/", StringComparison.Ordinal) ||
                    string.IsNullOrEmpty(Path.GetFileName(entryName));
                if (isDirectory)
                {
                    Directory.CreateDirectory(destination);
                    continue;
                }

                string? parent = Path.GetDirectoryName(destination);
                if (parent == null || !PathValidator.IsInside(root, parent))
                    throw new InvalidDataException("DPK contains an invalid destination path.");

                Directory.CreateDirectory(parent);
                using Stream source = entry.Open();
                using FileStream target = new(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                source.CopyTo(target);
            }
        }
    }
}
