using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace pylorak.TinyWall
{
    public enum UserAccess
    {
        None,
        ReadOnly
    };

    public static class FilesystemProtection
    {
        private static DirectorySecurity ToDirectorySecurity(List<FileSystemAccessRule> acl, SecurityIdentifier owner)
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, true);
            security.SetOwner(owner);
            foreach (var rule in acl)
                security.AddAccessRule(rule);
            return security;
        }

        private static FileSecurity ToFileSecurity(List<FileSystemAccessRule> acl, SecurityIdentifier owner)
        {
            var security = new FileSecurity();
            security.SetAccessRuleProtection(true, true);
            security.SetOwner(owner);
            foreach (var rule in acl)
                security.AddAccessRule(rule);
            return security;
        }

        private static void ReplaceFilesystemAccessRules(FileSystemInfo fsi, List<FileSystemAccessRule> newAcl, SecurityIdentifier newOwner)
        {
            static FileSystemSecurity GetAccessControl(FileSystemInfo fsi)
            {
                if (fsi is DirectoryInfo di)
                    return di.GetAccessControl();
                else if (fsi is FileInfo fi)
                    return fi.GetAccessControl();
                else
                    throw new ArgumentException("Unknown FileSystemInfo subclass.", nameof(fsi));
            }

            static void SetAccessControl(FileSystemInfo fsi, FileSystemSecurity fss)
            {
                if (fsi is DirectoryInfo di)
                    di.SetAccessControl(fss as DirectorySecurity);
                else if (fsi is FileInfo fi)
                    fi.SetAccessControl(fss as FileSecurity);
                else
                    throw new ArgumentException("Unknown FileSystemInfo subclass.", nameof(fsi));
            }

            // Disable inheritance first
            var acl = GetAccessControl(fsi);
            acl.SetAccessRuleProtection(true, true);
            SetAccessControl(fsi, acl);

            // Remove old rules
            acl = GetAccessControl(fsi);
            var ruleCollection = acl.GetAccessRules(true, true, typeof(SecurityIdentifier));
            foreach (var rule in ruleCollection)
            {
                if (rule is FileSystemAccessRule fsaRule)
                    acl.RemoveAccessRuleAll(fsaRule);
            }

            // Set new rules
            acl.SetOwner(newOwner);
            foreach (var rule in newAcl)
                acl.AddAccessRule(rule);

            // Apply
            SetAccessControl(fsi, acl);
        }

        private static SecurityIdentifier AdminIdentity { get; } = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        private static SecurityIdentifier SystemIdentity { get; } = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

        private const FileSystemRights NonAdminForbiddenRights =
            FileSystemRights.WriteData |
            FileSystemRights.AppendData |
            FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.WriteAttributes |
            FileSystemRights.Delete |
            FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership;

        private static List<FileSystemAccessRule>? _AdminOnlyFileAcl;
        private static List<FileSystemAccessRule>? _AdminOnlyDirAcl;
        private static List<FileSystemAccessRule>? _AdminRwUserRFileAcl;
        private static List<FileSystemAccessRule>? _AdminRwUserRDirAcl;

        private static List<FileSystemAccessRule> GetAcl(UserAccess userAccess, bool isDirectory)
        {
            var inheritance = isDirectory
                ? (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit)
                : InheritanceFlags.None;

            switch (userAccess)
            {
                case UserAccess.None:
                    if (isDirectory)
                    {
                        if (_AdminOnlyDirAcl is null)
                        {
                            var acl = new List<FileSystemAccessRule>
                            {
                                new FileSystemAccessRule(SystemIdentity, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow),
                                new FileSystemAccessRule(AdminIdentity, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow)
                            };
                            _AdminOnlyDirAcl = acl;
                        }
                        return _AdminOnlyDirAcl;
                    }
                    else
                    {
                        if (_AdminOnlyFileAcl is null)
                        {
                            var acl = new List<FileSystemAccessRule>
                            {
                                new FileSystemAccessRule(SystemIdentity, FileSystemRights.FullControl, AccessControlType.Allow),
                                new FileSystemAccessRule(AdminIdentity, FileSystemRights.FullControl, AccessControlType.Allow)
                            };
                            _AdminOnlyFileAcl = acl;
                        }
                        return _AdminOnlyFileAcl;
                    }
                case UserAccess.ReadOnly:
                    if (isDirectory)
                    {
                        if (_AdminRwUserRDirAcl is null)
                        {
                            var userIdentity = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                            var acl = new List<FileSystemAccessRule>
                            {
                                new FileSystemAccessRule(SystemIdentity, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow),
                                new FileSystemAccessRule(AdminIdentity, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow),
                                new FileSystemAccessRule(userIdentity, FileSystemRights.ReadAndExecute, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow)
                            };
                            _AdminRwUserRDirAcl = acl;
                        }
                        return _AdminRwUserRDirAcl;
                    }
                    else
                    {
                        if (_AdminRwUserRFileAcl is null)
                        {
                            var userIdentity = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                            var acl = new List<FileSystemAccessRule>
                            {
                                new FileSystemAccessRule(SystemIdentity, FileSystemRights.FullControl, AccessControlType.Allow),
                                new FileSystemAccessRule(AdminIdentity, FileSystemRights.FullControl, AccessControlType.Allow),
                                new FileSystemAccessRule(userIdentity, FileSystemRights.Read, AccessControlType.Allow)
                            };
                            _AdminRwUserRFileAcl = acl;
                        }
                        return _AdminRwUserRFileAcl;
                    }
            }

            throw new InvalidOperationException();
        }

        public static FileStream CreateProtectedFile(string filePath, FileShare share, UserAccess userAccess, FileSystemRights rights = FileSystemRights.FullControl)
        {
            return new FileStream(filePath, FileMode.CreateNew, rights, share, 4096, FileOptions.None, ToFileSecurity(GetAcl(userAccess, false), AdminIdentity));
        }

        public static void EnsureFolder(string folderPath, UserAccess userAccess)
        {
            // Create (if necessary) folder with correct ACLs
            var dir = new DirectoryInfo(folderPath);
            var acl = GetAcl(userAccess, true);
            dir.Create(ToDirectorySecurity(acl, AdminIdentity));

            // DirectoryInfo.Create(security) does nothing if the directory already exists.
            // So to make sure the directory gets the required ACLs, we set permissions again
            // just in case Create() did nothing.
            ReplaceFilesystemAccessRules(dir, acl, AdminIdentity);
        }

        public static void EnsureFile(string filePath, UserAccess userAccess)
        {
            try
            {
                using var _ = CreateProtectedFile(filePath, FileShare.None, userAccess, FileSystemRights.CreateFiles);
            }
            catch (IOException)
            {
                ReplaceFilesystemAccessRules(new FileInfo(filePath), GetAcl(userAccess, false), AdminIdentity);
            }
        }

        public static bool IsAdminProtectedFile(string filePath)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
                    return false;

                var fi = new FileInfo(filePath);
                FileSecurity security = fi.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);

                IdentityReference? owner = security.GetOwner(typeof(SecurityIdentifier));
                if ((owner is null) || (!owner.Equals(AdminIdentity) && !owner.Equals(SystemIdentity)))
                    return false;

                AuthorizationRuleCollection rules = security.GetAccessRules(true, true, typeof(SecurityIdentifier));
                foreach (object? obj in rules)
                {
                    if (obj is not FileSystemAccessRule rule)
                        continue;

                    if (rule.AccessControlType != AccessControlType.Allow)
                        continue;

                    if (rule.IdentityReference.Equals(AdminIdentity) || rule.IdentityReference.Equals(SystemIdentity))
                        continue;

                    if ((rule.FileSystemRights & NonAdminForbiddenRights) != 0)
                        return false;
                }

                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
