using System;
using System.IO.Pipes;
using System.Security.Principal;
using System.Threading;
using pylorak.Utilities;

namespace StrongWall
{
    /// <param name="callerSessionId">
    /// Terminal-services session of the connected client as reported by the kernel for the pipe
    /// (never taken from the message itself); null if it could not be determined.
    /// </param>
    internal delegate TwMessage PipeDataReceived(TwMessage req, bool callerIsAdmin, uint? callerSessionId);

    internal class PipeServerEndpoint : Disposable
    {
        private const int MAX_SERVER_INSTANCES = 4;

        private readonly Thread m_PipeWorkerThread;
        private readonly PipeDataReceived m_RcvCallback;
        private readonly string m_PipeName;

        private volatile bool m_Run = true;

        protected override void Dispose(bool disposing)
        {
            if (IsDisposed)
                return;

            m_Run = false;

            // Create a dummy connection so that worker thread gets out of the infinite WaitForConnection()
            try
            {
                using var npcs = new NamedPipeClientStream(".", m_PipeName, PipeDirection.InOut);
                npcs.Connect(500);
            }
            catch
            {
                // Worker may have already exited WaitForConnection().
            }

            if (disposing)
            {
                // Release managed resources
                m_PipeWorkerThread.Join(TimeSpan.FromMilliseconds(1000));
            }

            base.Dispose(disposing);
        }

        internal PipeServerEndpoint(PipeDataReceived recvCallback, string serverPipeName)
        {
            m_RcvCallback = recvCallback;
            m_PipeName = serverPipeName;

            m_PipeWorkerThread = new Thread(new ThreadStart(PipeServerWorker))
            {
                Name = "ServerPipeWorker",
                IsBackground = true
            };
            m_PipeWorkerThread.Start();
        }

        private NamedPipeServerStream CreateServerInstance(PipeSecurity ps)
        {
            return new NamedPipeServerStream(
                m_PipeName,
                PipeDirection.InOut,
                MAX_SERVER_INSTANCES,
                PipeTransmissionMode.Message,
                PipeOptions.WriteThrough,
                2048 * 10,
                2048 * 10,
                ps);
        }

        private void PipeServerWorker()
        {
            // Explicitly grant FullControl (including CreateNewInstance) only to SYSTEM and Administrators,
            // while granting AuthenticatedUsers only ReadWrite (which excludes CreateNewInstance).
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var authenticatedSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);

            PipeSecurity ps = new();
            ps.AddAccessRule(new PipeAccessRule(systemSid, PipeAccessRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(adminsSid, PipeAccessRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(authenticatedSid, PipeAccessRights.ReadWrite, System.Security.AccessControl.AccessControlType.Allow));

            // Keep a spare server instance alive across iterations so the pipe name is never vacated
            // between requests (eliminating any Named Pipe squatting/hijacking window).
            NamedPipeServerStream? nextServer = null;
            try
            {
                nextServer = CreateServerInstance(ps);

                while (m_Run)
                {
                    NamedPipeServerStream? pipeServer = null;
                    try
                    {
                        pipeServer = nextServer ?? CreateServerInstance(ps);
                        nextServer = null;

                        if (!pipeServer.IsConnected)
                        {
                            pipeServer.WaitForConnection();
                        }

                        // Pre-create the next instance BEFORE processing or closing the current connection
                        // so at least one SYSTEM-owned pipe instance always remains bound.
                        if (m_Run)
                        {
                            nextServer = CreateServerInstance(ps);
                        }
                        else
                        {
                            break;
                        }

                        pipeServer.ReadMode = PipeTransmissionMode.Message;

                        if (!AuthAsServer(pipeServer))
                            throw new InvalidOperationException("Client authentication failed.");

                        var req = SerializationHelper.DeserializeFromPipe<TwMessage>(pipeServer, 3000, TwMessageComError.Instance);
                        bool callerIsAdmin = IsPipeClientAdmin(pipeServer);
                        uint? callerSessionId = GetPipeClientSessionId(pipeServer);
                        var resp = m_RcvCallback(req, callerIsAdmin, callerSessionId);
                        SerializationHelper.SerializeToPipe(pipeServer, resp);
                    }
                    catch
                    {
                        if (m_Run && (nextServer is null))
                        {
                            try { nextServer = CreateServerInstance(ps); } catch { }
                        }
                        Thread.Sleep(50);
                    }
                    finally
                    {
                        if (m_Run && (nextServer is null))
                        {
                            try { nextServer = CreateServerInstance(ps); } catch { }
                        }
                        pipeServer?.Dispose();
                    }
                }
            }
            finally
            {
                nextServer?.Dispose();
            }
        }

        private static bool IsPipeClientAdmin(NamedPipeServerStream pipeServer)
        {
            bool isAdmin = false;
            bool checkedViaImpersonation = false;
            try
            {
                pipeServer.RunAsClient(() =>
                {
                    using var wi = WindowsIdentity.GetCurrent();
                    if (!wi.IsAnonymous)
                    {
                        var wp = new WindowsPrincipal(wi);
                        isAdmin = wi.IsSystem || wp.IsInRole(WindowsBuiltInRole.Administrator);
                        checkedViaImpersonation = true;
                    }
                });
            }
            catch
            {
                checkedViaImpersonation = false;
            }

            if (!checkedViaImpersonation)
            {
                try
                {
                    if (Utils.SafeNativeMethods.GetNamedPipeClientProcessId(pipeServer.SafePipeHandle, out uint clientPid))
                        isAdmin = pylorak.Windows.ProcessManager.IsProcessElevatedAdmin(clientPid);
                }
                catch
                {
                    isAdmin = false;
                }
            }

            return isAdmin;
        }

        private static uint? GetPipeClientSessionId(NamedPipeServerStream pipeServer)
        {
            try
            {
                if (Utils.SafeNativeMethods.GetNamedPipeClientSessionId(pipeServer.SafePipeHandle, out uint sessionId))
                    return sessionId;
            }
            catch
            {
                // Fall through: callers treat an unknown session as "not restricted to a session".
            }
            return null;
        }

        private static bool AuthAsServer(PipeStream stream)
        {
#if !DEBUG
            if (!Utils.SafeNativeMethods.GetNamedPipeClientProcessId(stream.SafePipeHandle, out uint clientPid))
                return false;

            string clientFilePath = Utils.GetPathOfProcess(clientPid);

            return clientFilePath.Equals(pylorak.Windows.ProcessManager.ExecutablePath, StringComparison.OrdinalIgnoreCase);
#else
            return true;
#endif
        }
    }
}
