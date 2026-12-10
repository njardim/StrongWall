using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace StrongWall.Tests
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

        [TestMethod]
        public void VersionDetector_TryFindVersionSpan_MatchesExpectedGrammarBoundsAndSelectionRules()
        {
            static void ExpectMatch(string input, string expectedSpan)
            {
                Assert.IsTrue(
                    VersionDetector.TryFindVersionSpan(input, out int start, out int length),
                    $"Expected version match in '{input}', but none was found.");
                Assert.AreEqual(expectedSpan, input.Substring(start, length), $"Unexpected span for '{input}'.");
            }

            static void ExpectNoMatch(string? input)
            {
                Assert.IsFalse(
                    VersionDetector.TryFindVersionSpan(input, out _, out _),
                    $"Expected no version match in '{input}', but one was reported.");
            }

            // Null, empty, and non-version inputs
            ExpectNoMatch(null);
            ExpectNoMatch(string.Empty);
            ExpectNoMatch(@"C:\Program Files\StrongWall\StrongWall.exe");
            ExpectNoMatch("app_123");
            ExpectNoMatch("1234567.1");
            ExpectNoMatch("1.1234567");

            // Core 2-4 component versions
            ExpectMatch("1.2", "1.2");
            ExpectMatch("1.2.3", "1.2.3");
            ExpectMatch("12.34.5678.90", "12.34.5678.90");
            ExpectMatch("123456.654321", "123456.654321");

            // Tag variants (alpha, beta, rc, optional delimiters and single digit)
            ExpectMatch("1.2.3-alpha", "1.2.3-alpha");
            ExpectMatch("1.2.3_BETA_2", "1.2.3_BETA_2");
            ExpectMatch("1.2.3.rc.1", "1.2.3.rc.1");
            ExpectMatch("1.2rc9", "1.2rc9");
            // A tag digit is a single digit, so "rc12" is not a tag; the core alone is still
            // right-bounded by "-" and is reported (same rule as upstream "x_1.2-beta12_y" -> "1.2").
            ExpectMatch("1.2.3-rc12", "1.2.3");
            ExpectMatch("1.2.3-rc1-x64", "1.2.3-rc1");

            // Left and right bounding rules & v/v. prefixes (span excludes v/v.)
            ExpectMatch("v1.2.3", "1.2.3");
            ExpectMatch("V1.2.3", "1.2.3");
            ExpectMatch("v.1.2.3", "1.2.3");
            ExpectMatch("app-v1.2.3-win64", "1.2.3");
            ExpectMatch("app_V.2.0.1_x86", "2.0.1");
            ExpectMatch("app.v3.4", "3.4");
            ExpectNoMatch("appv1.2.3");
            ExpectNoMatch("a1.2.3");
            ExpectNoMatch("1.2.3a");
            ExpectNoMatch("1.2.3.4.5");

            // Multi-candidate selection rules within a single segment
            ExpectMatch("pkg_1.0_v2.3.4", "2.3.4");               // Rule 1: unique v-prefixed wins
            ExpectMatch("pkg_1.0_2.3.4-beta1", "2.3.4-beta1");    // Rule 2: unique tagged wins
            ExpectMatch("pkg_1.0_build_2.0_x64", "1.0_build_2.0"); // Rule 3: plain candidates span leftmost..rightmost
            ExpectNoMatch("v1.0_v2.0");                           // Rule 4: two v-prefixed -> ambiguous
            ExpectNoMatch("1.0-rc1_2.0-rc2");                     // Rule 4: two tagged -> ambiguous

            // Real-world Windows application paths & multi-segment ambiguity rejection
            ExpectMatch(@"C:\Users\Alice\AppData\Local\Discord\app-1.0.9015\Discord.exe", "1.0.9015");
            ExpectMatch(@"C:\Program Files\Vendor\Product_v4.12.0-rc2\bin\product.exe", "4.12.0-rc2");
            ExpectNoMatch(@"C:\Apps\Suite-1.2\Runtime-2.0\app.exe");
        }

        // Reference cases of the original DEBUG-only VersionDetector.Test() self-check, which was
        // deleted from production code; kept here so the grammar cannot regress silently.
        [TestMethod]
        public void VersionDetector_TryFindVersionSpan_PreservesUpstreamReferenceCases()
        {
            var cases = new (string? Input, string? Expected)[]
            {
                // Basic detection
                ("app-0.11.0", "0.11.0"), ("2.14.0", "2.14.0"), ("app-01.02", "01.02"), ("1.234567.8", "1.234567.8"),
                ("Claude_1.44121.2.0_x64__pzs8sxrjxfjjc", "1.44121.2.0"), ("anthropic.claude-code-2.1.173-win32-x64", "2.1.173"),
                // Tag handling
                ("app-1.2.3-beta.1", "1.2.3-beta.1"), ("app-1.2.3-beta1", "1.2.3-beta1"), ("1.2-RC1", "1.2-RC1"),
                ("x_1.2-beta_y", "1.2-beta"), ("x_1.2beta_y", "1.2beta"), ("x_1.2.beta_y", "1.2.beta"),
                ("x_1.2.3.4.beta_y", "1.2.3.4.beta"), ("x_1.2-beta-", "1.2-beta"), ("x_1.2-beta-3z_y", "1.2-beta"),
                ("x_1.2-beta-3_y", "1.2-beta-3"), ("x_1.2-beta-3.4_y", "1.2-beta"), ("x_1.2-beta12_y", "1.2"),
                ("x_1.2-beta.34_y", "1.2"), ("x_1.2-alphabet_y", "1.2"),
                // "v" prefix
                ("app-v2.3.1", "2.3.1"), ("MyApp.v2.3.1", "2.3.1"), ("v2.3", "2.3"), ("V.2.3", "2.3"),
                ("myapp-v2.3.1-beta1.2", "2.3.1"), ("app-v1.2.3-beta1", "1.2.3-beta1"), ("app-v1.2.3-beta-1", "1.2.3-beta-1"),
                // Selection rules
                ("1.2-3.4", "1.2-3.4"), ("1.2-4.5.6", "1.2-4.5.6"), ("1.2-3.4-5.6", "1.2-3.4-5.6"), ("x_1.2_y-3.4", "1.2_y-3.4"),
                ("1.2_V3.4", "3.4"), ("1.2-v3.4", "3.4"), ("v1.2-3.4.5.6_x", "1.2"), ("v1.2-3.4-beta_x", "1.2"),
                ("v1.2-beta-v3.4", "1.2-beta"), ("x_1.2.3-beta_x", "1.2.3-beta"), ("x_1.2.3-1.2-beta_y", "1.2-beta"),
                // Failures
                ("dev2.3", null), ("xv.2.3", null), ("vv2.3", null), ("1.2v3.4", null), ("app-2.3.1.zip", null),
                ("x-1.2.exe", null), ("MyApp.2.3", null), ("v1.2-v3.4", null), ("v1.2.3-v4.5", null),
                ("x_1.2-beta-3.4-rc_y", null), ("1.2.3.4.5", null), ("1234567.8", null), ("x-1.2345678.9", null),
                ("x_1.2.3.4.5-beta_y", null), ("x_1.2.", null), ("x_1.2alphabet_y", null), ("app-1.2 ", null),
                ("app-123", null), (string.Empty, null), ("   ", null), (null, null),
                // Paths and segments
                (@"app-0.9.3\claude.exe", "0.9.3"), (@"app-1.0\app-2.0\x.exe", null), (@"app-1.0\app-1.0\x.exe", null),
                (@"C:\app-1.2/x-3.4", null), (@"\\srv\app-1.2\x", "1.2"), (@"C:\app-1.2", "1.2"),
                // Additional cases
                ("x.V.2.3_y", "2.3"), ("01.02.03-rc2", "01.02.03-rc2"), ("1.2_beta", "1.2_beta"), ("1.2.3.4.5.6.7.8", null),
                (@"C:\Program Files\Claude_1.44121.2.0_x64__pzs8sxrjxfjjc\Claude.exe", "1.44121.2.0"),
            };

            foreach (var (input, expected) in cases)
            {
                bool found = VersionDetector.TryFindVersionSpan(input, out int start, out int length);
                string? actual = found ? input!.Substring(start, length) : null;
                Assert.AreEqual(expected, actual, $"Unexpected version span for '{input ?? "<null>"}'.");
            }
        }
    }
}
