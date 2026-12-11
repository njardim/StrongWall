using System;
using System.IO;

namespace StrongWall
{
    public static class AppPaths
    {
        // Resolve the path of the assembly that contains this class (StrongWall.exe) rather than the process entry
        // assembly: GetEntryAssembly() returns null under unmanaged or test hosts (e.g. vstest's testhost), which made
        // this type initializer throw, and it would point at the wrong file if StrongWall.exe were ever hosted by
        // another managed executable. In a normal launch both resolve to the same file.
        public static string ExecutablePath { get; } = typeof(AppPaths).Assembly.Location;
        public static string ExecutableFolder { get; } = Path.GetDirectoryName(ExecutablePath);

        public static string PrivateTemp { get; } = Path.Combine(AppDataPath, "temp");

        public static string AppDataPath
        {
            get
            {
#if DEBUG
                return ExecutableFolder;
#else
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "StrongWall");
                if (!Directory.Exists(dir))
                    Directory.CreateDirectory(dir);
                return dir;
#endif
            }
        }

        public static string UserDataPath
        {
            get
            {
#if DEBUG
                return ExecutableFolder;
#else
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "StrongWall");
                if (!Directory.Exists(dir))
                    Directory.CreateDirectory(dir);
                return dir;
#endif
            }
        }

        public static void EmptyFolder(string folderPath, bool removeBase)
        {
            if (!Directory.Exists(folderPath))
                return;

            try
            {
                if (removeBase)
                {
                    Directory.Delete(folderPath, true);
                }
                else
                {
                    var files = Directory.GetFiles(folderPath);
                    foreach (var f in files)
                    {
                        try { File.Delete(f); }
                        catch { }
                    }

                    var dirs = Directory.GetDirectories(folderPath);
                    foreach (var d in dirs)
                    {
                        try { Directory.Delete(d, true); }
                        catch { }
                    }
                }
            }
            catch (DirectoryNotFoundException)
            {
                // It is possible to get here despite Exists()-check above due to TOCTOU.
                // Not an error, ignore.
            }
            catch (Exception e)
            {
                // We might be executing in an (un)installer, so never fail, only log.
                Utils.LogException(e, Utils.LOG_ID_INSTALLER);
            }
        }
    }
}
