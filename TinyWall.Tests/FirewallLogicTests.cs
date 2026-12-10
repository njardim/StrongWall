using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace pylorak.TinyWall.Tests
{
    [TestClass]
    public class FirewallLogicTests
    {
        [TestMethod]
        public void HostsFileManager_CompactHostsStream_StripsCommentsNormalizesWhitespaceAndDeduplicates()
        {
            string rawHosts = string.Join("\r\n", new[]
            {
                "# Leading header comment",
                "   ",
                "0.0.0.0\t\tads.example.com   # inline comment",
                "0.0.0.0   ADS.EXAMPLE.COM",
                "127.0.0.1   localhost",
                "malformed_single_token_without_ip",
                "#0.0.0.0 commented.out.example",
                "0.0.0.0 tracker.example.org"
            });

            using var reader = new StringReader(rawHosts);
            using var writer = new StringWriter();
            HostsFileManager.CompactHostsStream(reader, writer);

            string[] lines = writer.ToString().Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
            CollectionAssert.AreEqual(
                new[]
                {
                    "0.0.0.0 ads.example.com",
                    "127.0.0.1 localhost",
                    "0.0.0.0 tracker.example.org"
                },
                lines);
        }

        [TestMethod]
        public void ServerProfileConfiguration_AddExceptions_DeduplicatesEditedIdsAndMergesPermanentRules()
        {
            var profile = new ServerProfileConfiguration("Default");

            var original = new FirewallExceptionV3(GlobalSubject.Instance, new TcpUdpPolicy(unrestricted: false)
            {
                AllowedRemoteTcpConnectPorts = "80"
            })
            {
                CreationDate = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc)
            };

            // Editing an existing exception reuses the same Id with a newer timestamp and policy
            var editedSameId = new FirewallExceptionV3(GlobalSubject.Instance, HardBlockPolicy.Instance)
            {
                Id = original.Id,
                CreationDate = new DateTime(2026, 1, 2, 0, 0, 0, DateTimeKind.Utc)
            };

            profile.AddExceptions(new[] { original });
            Assert.AreEqual(1, profile.AppExceptions.Count);
            Assert.AreEqual(PolicyType.TcpUdpOnly, profile.AppExceptions[0].Policy.PolicyType);

            profile.AddExceptions(new[] { editedSameId });
            Assert.AreEqual(1, profile.AppExceptions.Count);
            Assert.AreEqual(PolicyType.HardBlock, profile.AppExceptions[0].Policy.PolicyType);
        }

        [TestMethod]
        public void WildcardPathMatcher_SyntaxAndPrecedence_BlocksUnsafePatternsAndOrdersDepthCorrectly()
        {
            Assert.AreEqual(WildcardValidation.ErrorEmptyParameter, WildcardPathMatcher.IsPatternSyntaxValid("   "));
            Assert.AreEqual(WildcardValidation.ErrorNotFullyQualified, WildcardPathMatcher.IsPatternSyntaxValid(@"relative\*\app.exe"));
            Assert.AreEqual(WildcardValidation.ErrorNetworkPath, WildcardPathMatcher.IsPatternSyntaxValid(@"\\fileserver\share\*\app.exe"));
            Assert.AreEqual(WildcardValidation.ErrorHasRelativeComponents, WildcardPathMatcher.IsPatternSyntaxValid(@"C:\Program Files\App\..\*\app.exe"));
            Assert.AreEqual(WildcardValidation.ErrorMissingWildcards, WildcardPathMatcher.IsPatternSyntaxValid(@"C:\Program Files\App\app.exe"));
            Assert.AreEqual(WildcardValidation.ErrorWildcardedFilename, WildcardPathMatcher.IsPatternSyntaxValid(@"C:\Program Files\App\v1\*.exe"));

            Assert.AreEqual(WildcardValidation.Success, WildcardPathMatcher.IsPatternSyntaxValid(@"C:\Program Files\Vendor\App-*\app.exe"));

            // Deeper literal prefix ("C:\Program Files\Vendor\App-*") must sort before shallower ("C:\Program Files\*\app.exe")
            int cmp = WildcardPathMatcher.ComparePatterns(
                @"C:\Program Files\Vendor\App-*\app.exe",
                @"C:\Program Files\*\app.exe");
            Assert.IsTrue(cmp < 0);
        }

        [TestMethod]
        public void ApplicationDatabase_Deserialization_PreservesCaseInsensitiveFlagsAndNonNullCollections()
        {
            byte[] mixedCaseFlagsJson = System.Text.Encoding.UTF8.GetBytes(
                "{\"Name\":\"CustomApp\",\"Flags\":{\"twui:special\":null,\"twui:recommended\":null}}");
            var app = SerializationHelper.Deserialize(mixedCaseFlagsJson, new DatabaseClasses.Application());
            Assert.IsNotNull(app.Components);
            Assert.IsTrue(app.HasFlag("TWUI:Special"));
            Assert.IsTrue(app.HasFlag("TWUI:Recommended"));

            byte[] nullCollectionsJson = System.Text.Encoding.UTF8.GetBytes(
                "{\"Name\":\"EmptyCollectionsApp\",\"Components\":null,\"Flags\":null}");
            var emptyApp = SerializationHelper.Deserialize(nullCollectionsJson, new DatabaseClasses.Application());
            Assert.IsNotNull(emptyApp.Components);
            Assert.IsNotNull(emptyApp.Flags);
            Assert.IsFalse(emptyApp.HasFlag("TWUI:Special"));
        }
    }
}
