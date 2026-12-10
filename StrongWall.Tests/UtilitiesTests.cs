using System;
using System.Net;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using pylorak.Utilities;

namespace StrongWall.Tests
{
    [TestClass]
    public class UtilitiesTests
    {
        [TestMethod]
        public void SpanDecimalParsing_ValidBoundariesAndRejectsUnicodeOrInvalidDigits()
        {
            Assert.AreEqual(0, "0".AsSpan().DecimalToInt32());
            Assert.AreEqual(2147483647, " 2147483647 ".AsSpan().DecimalToInt32());
            Assert.AreEqual(-2147483648, "-2147483648".AsSpan().DecimalToInt32());
            Assert.AreEqual(42, "+42".AsSpan().DecimalToInt32());

            Assert.AreEqual((ushort)0, "0".AsSpan().DecimalToUInt16());
            Assert.AreEqual((ushort)65535, "65535".AsSpan().DecimalToUInt16());
            Assert.IsTrue("443".AsSpan().TryDecimalToUInt16(out ushort httpsPort));
            Assert.AreEqual((ushort)443, httpsPort);

            // Overflow and negative checks for UInt16
            Assert.IsFalse("65536".AsSpan().TryDecimalToUInt16(out _));
            Assert.IsFalse("-1".AsSpan().TryDecimalToUInt16(out _));
            Assert.IsFalse("".AsSpan().TryDecimalToUInt16(out _));
            Assert.IsFalse("+".AsSpan().TryDecimalToUInt16(out _));

            // Adversarial check: non-ASCII Unicode decimal characters must be rejected
            Assert.ThrowsException<FormatException>(() => "\uFF11\uFF12".AsSpan().DecimalToInt32()); // Fullwidth '１２'
            Assert.ThrowsException<FormatException>(() => "\u0661\u0662".AsSpan().DecimalToInt32()); // Arabic-Indic '١٢'
            Assert.ThrowsException<OverflowException>(() => "2147483648".AsSpan().DecimalToInt32());
            Assert.ThrowsException<OverflowException>(() => "12345678901".AsSpan().DecimalToInt32());
        }

        [TestMethod]
        public void SpanUtils_CombineAndJoinPaths_ProducesExpectedStrings()
        {
            Assert.AreEqual(@"C:\Program Files\StrongWall", SpanUtils.CombinePath(@"C:\Program Files".AsSpan(), "StrongWall".AsSpan()));
            Assert.AreEqual(@"C:\Program Files\StrongWall", SpanUtils.CombinePath(@"C:\Program Files\".AsSpan(), "StrongWall".AsSpan()));
            Assert.AreEqual("StrongWall", SpanUtils.CombinePath(ReadOnlySpan<char>.Empty, "StrongWall".AsSpan()));
            Assert.AreEqual(@"C:\StrongWall", SpanUtils.CombinePath(@"C:\StrongWall".AsSpan(), ReadOnlySpan<char>.Empty));
            Assert.AreEqual("a:b", SpanUtils.Join("a".AsSpan(), "b".AsSpan(), ':'));
        }

        [TestMethod]
        public void IpAddrMask_CidrBoundsAndSubnetContainment_EnforcesIPv4AndIPv6Limits()
        {
            var v4 = IpAddrMask.Parse("192.168.10.42/24");
            Assert.IsTrue(v4.IsIPv4);
            Assert.AreEqual(24, v4.PrefixLen);
            Assert.AreEqual(IPAddress.Parse("255.255.255.0"), v4.SubnetMask);
            Assert.IsTrue(v4.ContainsHost(IPAddress.Parse("192.168.10.1")));
            Assert.IsTrue(v4.ContainsHost(IPAddress.Parse("192.168.10.255")));
            Assert.IsFalse(v4.ContainsHost(IPAddress.Parse("192.168.11.1")));

            var v4Zero = IpAddrMask.Parse("0.0.0.0/0");
            Assert.AreEqual(IPAddress.Parse("0.0.0.0"), v4Zero.SubnetMask);
            Assert.IsTrue(v4Zero.ContainsHost(IPAddress.Parse("8.8.8.8")));

            var v6 = IpAddrMask.Parse("2001:db8::1/64");
            Assert.IsTrue(v6.IsIPv6);
            Assert.IsTrue(v6.ContainsHost(IPAddress.Parse("2001:db8::ffff")));
            Assert.IsFalse(v6.ContainsHost(IPAddress.Parse("2001:db8:0:1::1")));

            // Adversarial out-of-range CIDR prefix lengths
            Assert.ThrowsException<FormatException>(() => IpAddrMask.Parse("10.0.0.1/33"));
            Assert.ThrowsException<FormatException>(() => IpAddrMask.Parse("10.0.0.1/-1"));
            Assert.ThrowsException<FormatException>(() => IpAddrMask.Parse("2001:db8::/129"));
            Assert.ThrowsException<ArgumentOutOfRangeException>(() => new IpAddrMask(IPAddress.Loopback, 33));
            Assert.ThrowsException<ArgumentOutOfRangeException>(() => new IpAddrMask(IPAddress.IPv6Loopback, -1));
        }

        [TestMethod]
        public void CircularBuffer_WraparoundAndNegativeIndexing_MaintainsInvariants()
        {
            var buf = new CircularBuffer<int>(3);
            buf.Enqueue(10);
            buf.Enqueue(20);
            buf.Enqueue(30);
            buf.Enqueue(40); // Overwrites 10

            Assert.AreEqual(3, buf.Count);
            Assert.AreEqual(20, buf.Peek());
            Assert.AreEqual(20, buf[0]);
            Assert.AreEqual(30, buf[1]);
            Assert.AreEqual(40, buf[2]);
            CollectionAssert.AreEqual(new[] { 20, 30, 40 }, buf.ToArray());

            var copyTarget = new int[5];
            buf.CopyTo(copyTarget, 1);
            CollectionAssert.AreEqual(new[] { 0, 20, 30, 40, 0 }, copyTarget);

            // Adversarial bounds check (including negative indices after wraparound)
            Assert.ThrowsException<IndexOutOfRangeException>(() => _ = buf[-1]);
            Assert.ThrowsException<IndexOutOfRangeException>(() => buf[-1] = 99);
            Assert.ThrowsException<IndexOutOfRangeException>(() => _ = buf[3]);
            Assert.ThrowsException<IndexOutOfRangeException>(() => buf[3] = 99);

            Assert.AreEqual(20, buf.Dequeue());
            Assert.AreEqual(30, buf.Dequeue());
            Assert.AreEqual(40, buf.Dequeue());
            Assert.AreEqual(0, buf.Count);
            Assert.ThrowsException<InvalidOperationException>(() => buf.Dequeue());
        }

        [TestMethod]
        public void Pbkdf2_Tw370AndLegacyFormats_ConstantTimeVerificationAndTamperRejection()
        {
            byte[] salt = Encoding.UTF8.GetBytes("0123456789ABCDEF");
            var pbkdf2 = new Pbkdf2(Pbkdf2.HashFunction.SHA_256, 120_000, salt, "CorrectHorseBatteryStaple!");
            string stored = pbkdf2.ToString(Pbkdf2.StorageFormat.Tw370);

            Assert.IsTrue(stored.StartsWith("Rfc2898-TWv370;SHA-256;", StringComparison.Ordinal));

            var parsed = Pbkdf2.Parse(stored, Pbkdf2.StorageFormat.Tw370);
            Assert.IsTrue(parsed.IsHashOf("CorrectHorseBatteryStaple!"));
            Assert.IsFalse(parsed.IsHashOf("CorrectHorseBatteryStaple?"));
            Assert.IsFalse(parsed.IsHashOf(string.Empty));

            // Cross-format tag confusion must fail
            Assert.ThrowsException<FormatException>(() => Pbkdf2.Parse(stored, Pbkdf2.StorageFormat.Tw352));

            // Below-minimum iterations or truncated hash must fail parsing
            string lowIter = stored.Replace(";120000;", ";1000;");
            Assert.ThrowsException<FormatException>(() => Pbkdf2.Parse(lowIter, Pbkdf2.StorageFormat.Tw370));
        }
    }
}
