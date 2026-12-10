using Microsoft.Samples.TaskDialog;
using pylorak.Utilities;
using pylorak.Windows;
using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace StrongWall
{
    internal class Updater
    {
        private enum UpdaterState
        {
            GettingDescriptor,
            DescriptorReady,
            DownloadingUpdate,
            UpdateDownloadReady
        }

        private UpdaterState State;
        private string ErrorMsg = string.Empty;
        private volatile int DownloadProgress;

        internal static void StartUpdate()
        {
            if (!Utils.RunningAsAdmin())
                throw new InsufficientPrivilegesException("Administrative privileges required.");

            var updater = new Updater();
            var descriptor = new UpdateDescriptor();
            updater.State = UpdaterState.GettingDescriptor;
            using var cts = new CancellationTokenSource();

            var TDialog = new TaskDialog
            {
                CustomMainIcon = Resources.Icons.firewall,
                WindowTitle = Resources.Messages.StrongWall,
                MainInstruction = Resources.Messages.StrongWallUpdater,
                Content = Resources.Messages.PleaseWaitWhileStrongWallChecksForUpdates,
                AllowDialogCancellation = false,
                CommonButtons = TaskDialogCommonButtons.Cancel,
                ShowMarqueeProgressBar = true,
                Callback = updater.DownloadTickCallback,
                CallbackData = updater,
                CallbackTimer = true
            };

            var updateTask = Task.Run(() =>
            {
                try
                {
                    descriptor = UpdateChecker.GetDescriptor(cts.Token);
                    updater.State = UpdaterState.DescriptorReady;
                }
                catch (OperationCanceledException)
                {
                }
                catch
                {
                    updater.ErrorMsg = Resources.Messages.ErrorCheckingForUpdates;
                }
            });

            switch (TDialog.Show())
            {
                case (int)DialogResult.Cancel:
                    cts.Cancel();
                    try { updateTask.Wait(1000); } catch { }
                    break;
                case (int)DialogResult.OK:
                    updater.CheckAppVersion(descriptor);
                    break;
                case (int)DialogResult.Abort:
                    Utils.ShowMessageBox(updater.ErrorMsg, Resources.Messages.StrongWall, TaskDialogCommonButtons.Ok, TaskDialogIcon.Error);
                    break;
            }
        }

        private void CheckAppVersion(UpdateDescriptor descriptor)
        {
            var UpdateModule = descriptor.GetModule(UpdateDescriptor.MODULE_NAME_MAINBIN);
            if (UpdateModule is not null)
            {
                if (!Version.TryParse(Application.ProductVersion, out Version? oldVersion)
                    || !Version.TryParse(UpdateModule.ComponentVersion, out Version? newVersion))
                {
                    UpdateModule = null;
                }
                else
                {
                    bool WindowsNew_AnyTwUpdate = VersionInfo.Win10v1903_OrNewer && (newVersion > oldVersion);
                    bool WindowsOld_TwMinorFixOnly = (newVersion > oldVersion) && (newVersion.Major == oldVersion.Major) && (newVersion.Minor == oldVersion.Minor);

                    if (!WindowsNew_AnyTwUpdate && !WindowsOld_TwMinorFixOnly)
                        UpdateModule = null;
                }
            }

            if (UpdateModule is not null)
            {
                string prompt = string.Format(CultureInfo.CurrentCulture, Resources.Messages.UpdateAvailable, UpdateModule.ComponentVersion);
                if (Utils.ShowMessageBox(prompt, Resources.Messages.StrongWallUpdater, TaskDialogCommonButtons.Yes | TaskDialogCommonButtons.No, TaskDialogIcon.Warning) == DialogResult.Yes)
                    DownloadUpdate(UpdateModule);
            }
            else
            {
                string prompt = Resources.Messages.NoUpdateAvailable;
                Utils.ShowMessageBox(prompt, Resources.Messages.StrongWallUpdater, TaskDialogCommonButtons.Ok, TaskDialogIcon.Information);
            }
        }

        private void DownloadUpdate(UpdateModule mainModule)
        {
            ErrorMsg = string.Empty;
            DownloadProgress = 0;
            var TDialog = new TaskDialog
            {
                CustomMainIcon = Resources.Icons.firewall,
                WindowTitle = Resources.Messages.StrongWall,
                MainInstruction = Resources.Messages.StrongWallUpdater,
                Content = Resources.Messages.DownloadingUpdate,
                AllowDialogCancellation = false,
                CommonButtons = TaskDialogCommonButtons.Cancel,
                ShowProgressBar = true,
                Callback = DownloadTickCallback,
                CallbackData = this,
                CallbackTimer = true,
                EnableHyperlinks = true
            };

            State = UpdaterState.DownloadingUpdate;
            byte[]? downloadData = null;

            if (!Uri.TryCreate(mainModule.UpdateURL, UriKind.Absolute, out Uri? updateUri)
                || !string.Equals(updateUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                Utils.ShowMessageBox(Resources.Messages.UpdateInstallError, Resources.Messages.StrongWall, TaskDialogCommonButtons.Ok, TaskDialogIcon.Error);
                return;
            }

            using var cts = new CancellationTokenSource();
            var downloadTask = Task.Run(() =>
            {
                try
                {
                    downloadData = UpdateChecker.DownloadBytesHttps(
                        updateUri,
                        UpdateChecker.MAX_INSTALLER_BYTES,
                        TimeSpan.FromSeconds(180),
                        pct => DownloadProgress = pct,
                        cts.Token);
                    State = UpdaterState.UpdateDownloadReady;
                }
                catch (OperationCanceledException)
                {
                }
                catch
                {
                    ErrorMsg = Resources.Messages.DownloadInterrupted;
                }
            });

            switch (TDialog.Show())
            {
                case (int)DialogResult.Cancel:
                    cts.Cancel();
                    try { downloadTask.Wait(1000); } catch { }
                    break;
                case (int)DialogResult.OK:
                    {
                        if ((downloadData is null) || (downloadData.Length == 0))
                        {
                            Utils.ShowMessageBox(Resources.Messages.UpdateInstallError, Resources.Messages.StrongWall, TaskDialogCommonButtons.Ok, TaskDialogIcon.Error);
                            return;
                        }

                        var tmpFilePath = Path.Combine(AppPaths.PrivateTemp, Utils.RandomString(12) + ".msi");
                        FilesystemProtection.EnsureFolder(Path.GetDirectoryName(tmpFilePath), UserAccess.None);
                        using (var tmpFileStream = FilesystemProtection.CreateProtectedFile(tmpFilePath, FileShare.None, UserAccess.None, FileSystemRights.Write))
                        {
                            tmpFileStream.Write(downloadData, 0, downloadData.Length);
                        }

                        // The handle to the MSI file is now closed, but there is no TOCTOU-vulnerability between
                        // writing/checking the file and its execution, because it is only accessible to admins.
                        bool hashMatches = !Utils.IsNullOrEmpty(mainModule.DownloadHash)
                            && Hasher.HashFile(tmpFilePath).Equals(mainModule.DownloadHash, StringComparison.OrdinalIgnoreCase);

                        if (hashMatches && IsTrustedInstallerSignature(tmpFilePath))
                        {
                            string msiexecPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "msiexec.exe");
                            Utils.StartProcessAndForget(msiexecPath, $"/i \"{tmpFilePath}\"", false, false);
                        }
                        else
                        {
                            try { File.Delete(tmpFilePath); } catch { }
                            Utils.ShowMessageBox(Resources.Messages.UpdateInstallError, Resources.Messages.StrongWall, TaskDialogCommonButtons.Ok, TaskDialogIcon.Error);
                        }
                        break;
                    }
                case (int)DialogResult.Abort:
                    Utils.ShowMessageBox(ErrorMsg, Resources.Messages.StrongWall, TaskDialogCommonButtons.Ok, TaskDialogIcon.Error);
                    break;
            }
        }

        private static bool IsTrustedInstallerSignature(string installerPath)
        {
            if (WinTrust.VerifyFileAuthenticode(installerPath) != WinTrust.VerifyResult.SIGNATURE_VALID)
                return false;

            // When the currently running StrongWall binary is Authenticode-signed, require the update MSI
            // to be signed by the same publisher (matching certificate Subject or public key).
            if (WinTrust.VerifyFileAuthenticode(AppPaths.ExecutablePath) == WinTrust.VerifyResult.SIGNATURE_VALID)
            {
                try
                {
                    using var currentCert = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(AppPaths.ExecutablePath);
                    using var updateCert = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(installerPath);
                    bool sameSubject = !string.IsNullOrEmpty(currentCert.Subject)
                        && string.Equals(currentCert.Subject, updateCert.Subject, StringComparison.Ordinal);
                    bool sameKey = string.Equals(currentCert.GetPublicKeyString(), updateCert.GetPublicKeyString(), StringComparison.OrdinalIgnoreCase);
                    if (!sameSubject && !sameKey)
                        return false;
                }
                catch
                {
                    return false;
                }
            }

            return true;
        }

        private bool DownloadTickCallback(ActiveTaskDialog taskDialog, TaskDialogNotificationArgs args, object? callbackData)
        {
            switch (args.Notification)
            {
                case TaskDialogNotification.Created:
                    if (State == UpdaterState.GettingDescriptor)
                        taskDialog.SetProgressBarMarquee(true, 25);
                    break;
                case TaskDialogNotification.Timer:
                    if (!string.IsNullOrEmpty(ErrorMsg))
                        taskDialog.ClickButton((int)DialogResult.Abort);
                    switch (State)
                    {
                        case UpdaterState.DescriptorReady:
                        case UpdaterState.UpdateDownloadReady:
                            taskDialog.ClickButton((int)DialogResult.OK);
                            break;
                        case UpdaterState.DownloadingUpdate:
                            taskDialog.SetProgressBarPosition(DownloadProgress);
                            break;
                    }
                    break;
            }
            return false;
        }
    }

    public static class UpdateChecker
    {
        internal const int MAX_DESCRIPTOR_BYTES = 256 * 1024;
        internal const int MAX_COMPRESSED_MODULE_BYTES = 32 * 1024 * 1024;
        internal const int MAX_INSTALLER_BYTES = 128 * 1024 * 1024;
        private const int MAX_HTTPS_REDIRECTS = 5;

        public const string URL_UPDATE_DESCRIPTOR = "https://github.com/njardim/StrongWall/releases/latest/download/update.json";

        // Populated at build time in official GitHub Actions releases from the public portion (Q.X || Q.Y)
        // of UPDATE_SIGNING_PRIVATE_KEY, or provisioned locally by an administrator in C:\ProgramData\StrongWall\update.pub.
        internal const string BUILTIN_PUBLIC_KEY_BASE64 = "";
        internal static string PublicKeyFilePath { get; set; } = Path.Combine(AppPaths.AppDataPath, "update.pub");

        private static readonly HttpClient SharedHttpClient = CreateHttpClient();

        private static HttpClient CreateHttpClient()
        {
            var handler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.None,
                UseCookies = false
            };

            var client = new HttpClient(handler, disposeHandler: true)
            {
                Timeout = Timeout.InfiniteTimeSpan
            };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("StrongWall-Updater/1.0");
            return client;
        }

        private static bool IsRedirectStatus(HttpStatusCode code)
        {
            return (code == HttpStatusCode.MovedPermanently)
                || (code == HttpStatusCode.Found)
                || (code == HttpStatusCode.SeeOther)
                || (code == HttpStatusCode.TemporaryRedirect)
                || ((int)code == 308);
        }

        internal static byte[] DownloadBytesHttps(
            Uri initialUri,
            int maxBytes,
            TimeSpan timeout,
            Action<int>? progressCallback = null,
            CancellationToken externalToken = default)
        {
            if (initialUri is null || !initialUri.IsAbsoluteUri
                || !string.Equals(initialUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Refusing update request over non-HTTPS URI.");
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(externalToken);
            timeoutCts.CancelAfter(timeout);
            CancellationToken token = timeoutCts.Token;

            Uri currentUri = initialUri;
            for (int redirectCount = 0; ; ++redirectCount)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, currentUri);
                if (redirectCount == 0)
                {
                    try { request.Headers.TryAddWithoutValidation("TW-Version", Application.ProductVersion); } catch { }
                }

                using HttpResponseMessage response = SharedHttpClient
                    .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token)
                    .GetAwaiter()
                    .GetResult();

                if (IsRedirectStatus(response.StatusCode))
                {
                    if (redirectCount >= MAX_HTTPS_REDIRECTS)
                        throw new IOException("Too many HTTP redirects while downloading update.");

                    Uri? location = response.Headers.Location;
                    if (location is null)
                        throw new IOException("Redirect response missing Location header.");

                    Uri nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
                    if (!string.Equals(nextUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Refusing HTTPS-to-HTTP downgrade redirect during update.");

                    currentUri = nextUri;
                    continue;
                }

                response.EnsureSuccessStatusCode();

                long? contentLength = response.Content.Headers.ContentLength;
                if (contentLength.HasValue && ((contentLength.Value < 0) || (contentLength.Value > maxBytes)))
                    throw new InvalidDataException($"Update payload size ({contentLength.Value}) exceeds allowed limit ({maxBytes}).");

                using Stream networkStream = response.Content.ReadAsStreamAsync().GetAwaiter().GetResult();
                using var memoryStream = new MemoryStream(contentLength.HasValue ? (int)contentLength.Value : 16 * 1024);
                byte[] buffer = new byte[16 * 1024];
                long totalRead = 0;

                while (true)
                {
                    token.ThrowIfCancellationRequested();
                    int read = networkStream.ReadAsync(buffer, 0, buffer.Length, token).GetAwaiter().GetResult();
                    if (read == 0)
                        break;

                    totalRead += read;
                    if (totalRead > maxBytes)
                        throw new InvalidDataException($"Update stream exceeded maximum allowed size of {maxBytes} bytes.");

                    memoryStream.Write(buffer, 0, read);

                    if ((progressCallback is not null) && contentLength.HasValue && (contentLength.Value > 0))
                    {
                        int pct = (int)Math.Min(100L, (totalRead * 100L) / contentLength.Value);
                        progressCallback(pct);
                    }
                }

                progressCallback?.Invoke(100);
                return memoryStream.ToArray();
            }
        }

        internal static string? GetConfiguredPublicKey()
        {
            if (!string.IsNullOrWhiteSpace(BUILTIN_PUBLIC_KEY_BASE64))
                return BUILTIN_PUBLIC_KEY_BASE64.Trim();

            try
            {
                if (FilesystemProtection.IsAdminProtectedFile(PublicKeyFilePath))
                {
                    string keyFromDisk = File.ReadAllText(PublicKeyFilePath, Encoding.UTF8).Trim();
                    if (!string.IsNullOrEmpty(keyFromDisk))
                        return keyFromDisk;
                }
            }
            catch
            {
            }

            return null;
        }

        public static UpdateDescriptor ValidateAndParseDescriptor(byte[] descriptorBytes, string? publicKeyBase64)
        {
            if ((descriptorBytes is null) || (descriptorBytes.Length == 0) || (descriptorBytes.Length > MAX_DESCRIPTOR_BYTES))
                throw new InvalidDataException("Update descriptor size is out of bounds.");

            if (string.IsNullOrWhiteSpace(publicKeyBase64))
                throw new CryptographicException("No ECDSA update verification public key is configured.");

            var descriptor = SerializationHelper.Deserialize(descriptorBytes, new UpdateDescriptor());
            if (!string.Equals(descriptor.MagicWord, UpdateDescriptor.EXPECTED_MAGIC_WORD, StringComparison.Ordinal))
                throw new ApplicationException("Bad update descriptor file.");

            if (!descriptor.VerifySignature(publicKeyBase64!))
                throw new CryptographicException("Update descriptor ECDSA P-256 signature verification failed.");

            return descriptor;
        }

        internal static UpdateDescriptor GetDescriptor(CancellationToken cancellationToken = default)
        {
            string? publicKey = GetConfiguredPublicKey();
            if (string.IsNullOrWhiteSpace(publicKey))
                throw new CryptographicException("No ECDSA update verification public key is configured.");

            var descriptorBytes = DownloadBytesHttps(
                new Uri(URL_UPDATE_DESCRIPTOR),
                MAX_DESCRIPTOR_BYTES,
                TimeSpan.FromSeconds(20),
                null,
                cancellationToken);

            return ValidateAndParseDescriptor(descriptorBytes, publicKey);
        }
    }
}
