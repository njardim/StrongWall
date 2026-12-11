using DarkModeForms;
using pylorak.Windows;
using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Windows.Forms;

namespace StrongWall
{
    internal sealed class AutoLearnAlertForm : Form
    {
        [SuppressUnmanagedCodeSecurity]
        private static class NativeIconMethods
        {
            [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
            internal static extern int SHDefExtractIconW(
                [MarshalAs(UnmanagedType.LPWStr)] string pszIconFile,
                int iIndex,
                uint uFlags,
                out IntPtr phiconLarge,
                out IntPtr phiconSmall,
                uint nIconSize);

            [DllImport("user32.dll", SetLastError = false)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool DestroyIcon(IntPtr hIcon);
        }

        private readonly PictureBox _picAppIcon;
        private readonly Label _lblPromptMessage;
        private readonly Label _lblExecutablePath;
        private readonly Button _btnBlock;
        private readonly Button _btnAllow;
        private readonly DarkModeCS? _darkMode;
        private Bitmap? _appIconBitmap;
        private Action<bool>? _decisionCallback;
        private bool _decisionDispatched;
        private bool _dismissingSilently;

        internal AutoLearnAlertForm(
            AutoLearnCandidate candidate,
            string? resolvedDomain,
            ControllerSettings controllerSettings,
            Action<bool> decisionCallback)
        {
            if (candidate is null)
                throw new ArgumentNullException(nameof(candidate));

            _decisionCallback = decisionCallback ?? throw new ArgumentNullException(nameof(decisionCallback));

            float scale = Utils.DpiScalingFactor;
            int iconPx = Math.Max(64, (int)Math.Round(64 * scale));
            int pad = (int)Math.Round(16 * scale);
            int gap = (int)Math.Round(16 * scale);
            int contentWidth = (int)Math.Round(400 * scale);
            int btnWidth = (int)Math.Round(104 * scale);
            int btnHeight = (int)Math.Round(30 * scale);
            int btnGap = (int)Math.Round(10 * scale);

            SuspendLayout();

            AutoScaleMode = AutoScaleMode.None;
            Text = Resources.Messages.AutoLearnAlertTitle;
            Icon = Resources.Icons.firewall;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = true;
            TopMost = true;
            StartPosition = FormStartPosition.CenterScreen;
            Font = SystemFonts.MessageBoxFont ?? DefaultFont;

            _picAppIcon = new PictureBox
            {
                Name = "picAppIcon",
                Location = new Point(pad, pad),
                Size = new Size(iconPx, iconPx),
                SizeMode = PictureBoxSizeMode.Zoom,
                TabStop = false
            };
            _appIconBitmap = ExtractHighResAppIcon(candidate.AppPath, iconPx);
            _picAppIcon.Image = _appIconBitmap;

            string appDisplayName = FormatApplicationDisplayName(candidate.AppPath);
            string connectionTarget = candidate.FormatConnectionTarget(resolvedDomain);
            string domainDisplay = !string.IsNullOrWhiteSpace(resolvedDomain)
                ? resolvedDomain!
                : Resources.Messages.AutoLearnNoDomain;
            string ipDisplay = string.IsNullOrWhiteSpace(candidate.TargetIp) ? "-" : candidate.TargetIp;
            string portDisplay = candidate.TargetPort > 0
                ? candidate.TargetPort.ToString(CultureInfo.InvariantCulture)
                : "*";
            string protocolDisplay = AutoLearnCandidate.FormatProtocolName(candidate.Protocol);

            string messageText = string.Format(
                CultureInfo.CurrentCulture,
                Resources.Messages.AutoLearnAlertMessage,
                appDisplayName,
                connectionTarget,
                domainDisplay,
                ipDisplay,
                portDisplay,
                protocolDisplay);

            string pathText = string.Format(
                CultureInfo.CurrentCulture,
                Resources.Messages.AutoLearnAlertPathLabel,
                candidate.AppPath);

            int textLeft = pad + iconPx + gap;

            _lblPromptMessage = new Label
            {
                Name = "lblPromptMessage",
                Location = new Point(textLeft, pad),
                MaximumSize = new Size(contentWidth, 0),
                AutoSize = true,
                Text = messageText,
                UseMnemonic = false
            };

            _lblExecutablePath = new Label
            {
                Name = "lblExecutablePath",
                Location = new Point(textLeft, pad + (int)Math.Round(48 * scale)),
                MaximumSize = new Size(contentWidth, 0),
                AutoSize = true,
                ForeColor = SystemColors.GrayText,
                Text = pathText,
                UseMnemonic = false
            };

            _btnBlock = new Button
            {
                Name = "btnBlock",
                Size = new Size(btnWidth, btnHeight),
                Text = Resources.Messages.AutoLearnBlockButton,
                Image = GlobalInstances.CancelBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                ImageAlign = ContentAlignment.MiddleLeft,
                UseVisualStyleBackColor = true,
                TabIndex = 0
            };
            _btnBlock.Click += (_, _) => SubmitDecision(allow: false);

            _btnAllow = new Button
            {
                Name = "btnAllow",
                Size = new Size(btnWidth, btnHeight),
                Text = Resources.Messages.AutoLearnAllowButton,
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                ImageAlign = ContentAlignment.MiddleLeft,
                UseVisualStyleBackColor = true,
                TabIndex = 1
            };
            _btnAllow.Click += (_, _) => SubmitDecision(allow: true);

            // Pressing Esc safely blocks/dismisses rather than allowing network access.
            CancelButton = _btnBlock;

            Controls.Add(_picAppIcon);
            Controls.Add(_lblPromptMessage);
            Controls.Add(_lblExecutablePath);
            Controls.Add(_btnBlock);
            Controls.Add(_btnAllow);

            Utils.SetRightToLeft(this);
            ResumeLayout(performLayout: true);

            // Measure natural label heights and compute final dialog dimensions so long paths/domains never clip.
            int pathTop = _lblPromptMessage.Bottom + (int)Math.Round(10 * scale);
            _lblExecutablePath.Location = new Point(textLeft, pathTop);

            int rightEdge = Math.Max(
                textLeft + contentWidth,
                Math.Max(_lblPromptMessage.Right, _lblExecutablePath.Right));
            int contentBottom = Math.Max(_picAppIcon.Bottom, _lblExecutablePath.Bottom);
            int buttonsTop = contentBottom + (int)Math.Round(18 * scale);

            _btnAllow.Location = new Point(rightEdge - btnWidth, buttonsTop);
            _btnBlock.Location = new Point(_btnAllow.Left - btnGap - btnWidth, buttonsTop);

            ClientSize = new Size(rightEdge + pad, buttonsTop + btnHeight + pad);

            if (Utils.IsDarkModeActive(controllerSettings))
            {
                _darkMode = new DarkModeCS(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                if (_darkMode.IsDarkMode)
                {
                    _lblExecutablePath.ForeColor = Color.Silver;
                }
            }

            ActiveControl = _btnBlock;
        }

        internal void DismissSilently()
        {
            _dismissingSilently = true;
            _decisionCallback = null;
            if (!IsDisposed)
            {
                try
                {
                    Close();
                }
                catch
                {
                }
            }
        }

        private void SubmitDecision(bool allow)
        {
            if (_decisionDispatched || _dismissingSilently)
                return;

            _decisionDispatched = true;
            Action<bool>? callback = _decisionCallback;
            _decisionCallback = null;

            try
            {
                Close();
            }
            catch
            {
            }

            callback?.Invoke(allow);
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            base.OnFormClosed(e);

            if (!_decisionDispatched && !_dismissingSilently)
            {
                _decisionDispatched = true;
                Action<bool>? callback = _decisionCallback;
                _decisionCallback = null;
                // Closing the alert window via [X] or Alt+F4 defaults to Block (never silently allow).
                callback?.Invoke(false);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _picAppIcon.Image = null;
                _appIconBitmap?.Dispose();
                _appIconBitmap = null;
            }
            base.Dispose(disposing);
        }

        private static string FormatApplicationDisplayName(string appPath)
        {
            string exeName = Path.GetFileName(appPath);
            if (string.IsNullOrEmpty(exeName))
                return appPath;

            try
            {
                if (!NetworkPath.IsNetworkPath(appPath) && File.Exists(appPath))
                {
                    string? desc = FileVersionInfo.GetVersionInfo(appPath).FileDescription?.Trim();
                    if (!string.IsNullOrEmpty(desc)
                        && !string.Equals(desc, exeName, StringComparison.OrdinalIgnoreCase)
                        && !string.Equals(desc, Path.GetFileNameWithoutExtension(exeName), StringComparison.OrdinalIgnoreCase))
                    {
                        return string.Concat(desc, " (", exeName, ")");
                    }
                }
            }
            catch
            {
            }

            return exeName;
        }

        private static Bitmap ExtractHighResAppIcon(string appPath, int targetPx)
        {
            try
            {
                if (!string.IsNullOrEmpty(appPath) && !NetworkPath.IsNetworkPath(appPath) && File.Exists(appPath))
                {
                    uint packedSizes = (uint)((16 << 16) | (targetPx & 0xFFFF));
                    int hr = NativeIconMethods.SHDefExtractIconW(appPath, 0, 0, out IntPtr hLarge, out IntPtr hSmall, packedSizes);
                    try
                    {
                        if ((hr == 0) && (hLarge != IntPtr.Zero))
                        {
                            using var extracted = Icon.FromHandle(hLarge);
                            using var rawBmp = extracted.ToBitmap();
                            return RenderContainedHighQuality(rawBmp, targetPx);
                        }
                    }
                    finally
                    {
                        if (hLarge != IntPtr.Zero)
                            _ = NativeIconMethods.DestroyIcon(hLarge);
                        if (hSmall != IntPtr.Zero)
                            _ = NativeIconMethods.DestroyIcon(hSmall);
                    }
                }
            }
            catch
            {
            }

            using Bitmap? fallback = Utils.GetIconContained(".exe", targetPx, targetPx);
            if (fallback is not null)
                return RenderContainedHighQuality(fallback, targetPx);

            // Resources.Icons.executable is already a Bitmap, cached and shared by the ResourceManager
            // (other forms use the same instance), so render from it without taking ownership or disposing it.
            return RenderContainedHighQuality(Resources.Icons.executable, targetPx);
        }

        private static Bitmap RenderContainedHighQuality(Bitmap source, int targetPx)
        {
            var canvas = new Bitmap(targetPx, targetPx);
            using (Graphics g = Graphics.FromImage(canvas))
            {
                g.Clear(Color.Transparent);
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;

                float scale = Math.Min((float)targetPx / Math.Max(1, source.Width), (float)targetPx / Math.Max(1, source.Height));
                int drawW = Math.Max(1, (int)Math.Round(source.Width * scale));
                int drawH = Math.Max(1, (int)Math.Round(source.Height * scale));
                int drawX = (targetPx - drawW) / 2;
                int drawY = (targetPx - drawH) / 2;
                g.DrawImage(source, new Rectangle(drawX, drawY, drawW, drawH));
            }
            return canvas;
        }
    }
}
