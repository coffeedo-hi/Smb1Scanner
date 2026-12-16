using System.Buffers.Binary;
using System.Drawing;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Smb1Scanner.Models;
using Smb1Scanner.Services;

namespace Smb1Scanner.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static async Task<int> Main()
    {
        RunTest("IpRangeParser_CidrAndRanges", TestIpRangeParser);
        RunTest("SmbProtocolProbe_PacketFormats", TestPacketFormats);
        RunTest("SmbProtocolProbe_ResponseParsing", TestResponseParsing);
        RunTest("CsvExporter_Utf8BomAndEscaping", TestCsvExporter);
        RunTest("AppIcon_EmbeddedResourceValid", TestEmbeddedAppIcon);

        await RunAsyncTest("MockServer_Smb1AndSmb2Enabled", TestMockSmb1AndSmb2EnabledAsync);
        await RunAsyncTest("MockServer_Smb1ResetSmb2Enabled", TestMockSmb1ResetSmb2EnabledAsync);
        await RunAsyncTest("MockServer_NonSmbService", TestMockNonSmbServiceAsync);
        await RunAsyncTest("MockServer_ClosedPort", TestClosedPortAsync);
        await RunAsyncTest("Loopback_LiveSmokeCheck", TestLoopbackSmokeAsync);

        Console.WriteLine();
        Console.WriteLine($"Summary: {_passed} passed, {_failed} failed.");
        return _failed == 0 ? 0 : 1;
    }

    private static void RunTest(string name, Action test)
    {
        try
        {
            test();
            _passed++;
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine($"[FAIL] {name}: {ex.Message}");
        }
    }

    private static async Task RunAsyncTest(string name, Func<Task> test)
    {
        try
        {
            await test();
            _passed++;
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine($"[FAIL] {name}: {ex.Message}");
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    private static void AssertThrows<TException>(Action action, string message) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }

        throw new InvalidOperationException(message);
    }

    private static void TestIpRangeParser()
    {
        IReadOnlyList<IPAddress> cidr24 = IpRangeParser.Parse("192.168.0.1/24");
        Assert(cidr24.Count == 254, $"Expected 254 IPs for /24, got {cidr24.Count}");
        Assert(cidr24[0].ToString() == "192.168.0.1", "First IP of /24 should be .1");
        Assert(cidr24[^1].ToString() == "192.168.0.254", "Last IP of /24 should be .254");

        IReadOnlyList<IPAddress> cidr30 = IpRangeParser.Parse("10.0.0.0/30");
        Assert(cidr30.Count == 2 && cidr30[0].ToString() == "10.0.0.1" && cidr30[1].ToString() == "10.0.0.2",
            "CIDR /30 should yield 10.0.0.1..10.0.0.2");

        IReadOnlyList<IPAddress> cidr31 = IpRangeParser.Parse("10.0.0.0/31");
        Assert(cidr31.Count == 2 && cidr31[0].ToString() == "10.0.0.0" && cidr31[1].ToString() == "10.0.0.1",
            "CIDR /31 should yield 10.0.0.0..10.0.0.1");

        IReadOnlyList<IPAddress> cidr32 = IpRangeParser.Parse("10.0.0.5/32");
        Assert(cidr32.Count == 1 && cidr32[0].ToString() == "10.0.0.5", "CIDR /32 should yield 1 IP");

        IReadOnlyList<IPAddress> fullRange = IpRangeParser.Parse("192.168.0.10-192.168.0.15");
        Assert(fullRange.Count == 6 && fullRange[0].ToString() == "192.168.0.10" && fullRange[^1].ToString() == "192.168.0.15",
            "Full range failed");

        IReadOnlyList<IPAddress> shortRange = IpRangeParser.Parse("192.168.0.10-15");
        Assert(shortRange.Count == 6 && shortRange[0].ToString() == "192.168.0.10" && shortRange[^1].ToString() == "192.168.0.15",
            "Shorthand range failed");

        IReadOnlyList<IPAddress> single = IpRangeParser.Parse("172.16.1.20");
        Assert(single.Count == 1 && single[0].ToString() == "172.16.1.20", "Single IP failed");

        AssertThrows<FormatException>(() => IpRangeParser.Parse(""), "Empty string should throw");
        AssertThrows<FormatException>(() => IpRangeParser.Parse("192.168.0.1/33"), "Prefix /33 should throw");
        AssertThrows<FormatException>(() => IpRangeParser.Parse("192.168.0.20-10"), "Reversed range should throw");
        AssertThrows<FormatException>(() => IpRangeParser.Parse("10.0.0.0/15"), "Over-limit CIDR should throw");
    }

    private static void TestPacketFormats()
    {
        byte[] smb1 = SmbProtocolProbe.BuildSmb1NegotiateRequest();
        int nbLen1 = (smb1[1] << 16) | (smb1[2] << 8) | smb1[3];
        Assert(smb1[0] == 0x00 && nbLen1 == smb1.Length - 4, "SMBv1 NetBIOS header length mismatch");
        Assert(smb1[4] == 0xFF && smb1[5] == (byte)'S' && smb1[6] == (byte)'M' && smb1[7] == (byte)'B', "SMBv1 magic mismatch");
        Assert(smb1[8] == 0x72, "SMBv1 command must be 0x72");

        string ascii1 = Encoding.ASCII.GetString(smb1);
        Assert(ascii1.Contains("NT LM 0.12", StringComparison.Ordinal), "SMBv1 must include NT LM 0.12");
        Assert(!ascii1.Contains("SMB 2.002", StringComparison.Ordinal) && !ascii1.Contains("SMB 2.???", StringComparison.Ordinal),
            "SMBv1 probe must NOT include SMB2 dialects");

        byte[] smb2 = SmbProtocolProbe.BuildSmb2NegotiateRequest();
        Assert(smb2.Length == 162, $"SMB2 packet expected 162 bytes, got {smb2.Length}");
        int nbLen2 = (smb2[1] << 16) | (smb2[2] << 8) | smb2[3];
        Assert(nbLen2 == 158, $"SMB2 NetBIOS length expected 158, got {nbLen2}");
        Assert(smb2[4] == 0xFE && smb2[5] == (byte)'S' && smb2[6] == (byte)'M' && smb2[7] == (byte)'B', "SMB2 magic mismatch");
        uint ctxOffset = BinaryPrimitives.ReadUInt32LittleEndian(smb2.AsSpan(4 + 92, 4));
        Assert(ctxOffset == 112 && ctxOffset % 8 == 0, "SMB2 NegotiateContextOffset must be 112 (8-byte aligned)");
        ushort ctxType = BinaryPrimitives.ReadUInt16LittleEndian(smb2.AsSpan(4 + 112, 2));
        Assert(ctxType == 0x0001, "Preauth integrity context type must be 0x0001");
    }

    private static void TestResponseParsing()
    {
        byte[] smb1Ok = BuildMockSmb1ResponsePayload(dialectIndex: 5, ntStatus: 0);
        var res1 = SmbProtocolProbe.ParseSmb1NegotiateResponse(smb1Ok);
        Assert(res1.Status == Smb1Status.Enabled && res1.Dialect == "NT LM 0.12", "Should parse SMB1 enabled");

        byte[] smb1Rejected = BuildMockSmb1ResponsePayload(dialectIndex: 0xFFFF, ntStatus: 0);
        var res2 = SmbProtocolProbe.ParseSmb1NegotiateResponse(smb1Rejected);
        Assert(res2.Status == Smb1Status.Disabled, "0xFFFF dialect index must be Disabled");

        byte[] smb1Err = BuildMockSmb1ResponsePayload(dialectIndex: 5, ntStatus: 0xC0000022);
        var res3 = SmbProtocolProbe.ParseSmb1NegotiateResponse(smb1Err);
        Assert(res3.Status == Smb1Status.Disabled, "Non-zero NTSTATUS must be Disabled");

        foreach (ushort rev in new ushort[] { 0x0202, 0x0210, 0x0311 })
        {
            byte[] smb2Ok = BuildMockSmb2ResponsePayload(rev);
            var res2Parsed = SmbProtocolProbe.ParseSmb2NegotiateResponse(smb2Ok);
            Assert(res2Parsed.Supported && !string.IsNullOrEmpty(res2Parsed.Dialect), $"SMB2 0x{rev:X4} parse failed");
        }
    }

    private static void TestCsvExporter()
    {
        string tempPath = Path.Combine(Path.GetTempPath(), $"smb1_test_{Guid.NewGuid():N}.csv");
        try
        {
            var results = new[]
            {
                new ScanResult
                {
                    IpAddress = IPAddress.Parse("192.168.0.10"),
                    IpNumeric = IpRangeParser.ToUInt32(IPAddress.Parse("192.168.0.10")),
                    IpString = "192.168.0.10",
                    Hostname = "filesrv,01",
                    Port445Status = PortStatus.Open,
                    Smb1Status = Smb1Status.Enabled,
                    Smb1Dialect = "NT LM 0.12",
                    Smb2Or3Supported = true,
                    Smb2Or3Dialect = "SMB 3.1.1",
                    ResponseTimeMs = 4,
                    Notes = "Quote \"test\""
                }
            };

            CsvExporter.Export(tempPath, results);
            byte[] raw = File.ReadAllBytes(tempPath);
            Assert(raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF, "CSV must start with UTF-8 BOM");

            string text = File.ReadAllText(tempPath, Encoding.UTF8);
            Assert(text.Contains("\"filesrv,01\"", StringComparison.Ordinal), "Comma field must be quoted");
            Assert(text.Contains("\"Quote \"\"test\"\"\"", StringComparison.Ordinal), "Quote field must be escaped");
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }

    private static void TestEmbeddedAppIcon()
    {
        using Stream? stream = typeof(MainForm).Assembly.GetManifestResourceStream("Smb1Scanner.Assets.app.ico");
        Assert(stream is not null, "Embedded resource Smb1Scanner.Assets.app.ico not found");
        using var icon = new Icon(stream!);
        Assert(icon.Width > 0 && icon.Height > 0, "Loaded Icon must have valid dimensions");
    }

    private static async Task TestMockSmb1AndSmb2EnabledAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task serverTask = ServeConnectionsAsync(listener, cts.Token, (magic, stream) =>
        {
            byte[] payload = magic == 0xFF
                ? BuildMockSmb1ResponsePayload(dialectIndex: 5, ntStatus: 0)
                : BuildMockSmb2ResponsePayload(0x0311);
            byte[] framed = WrapNetBios(payload);
            stream.Write(framed, 0, framed.Length);
        });

        SmbProbeOutcome outcome = await SmbProtocolProbe.ProbeHostAsync(IPAddress.Loopback, 1500, cts.Token, port);
        cts.Cancel();
        await IgnoreCancelledAsync(serverTask);

        Assert(outcome.Port445Status == PortStatus.Open, "Port should be Open");
        Assert(outcome.Smb1Status == Smb1Status.Enabled, $"Expected SMB1 Enabled, got {outcome.Smb1Status}");
        Assert(outcome.Smb1Dialect == "NT LM 0.12", "Expected NT LM 0.12 dialect");
        Assert(outcome.Smb2Or3Supported == true && outcome.Smb2Or3Dialect == "SMB 3.1.1", "Expected SMB 3.1.1 supported");
    }

    private static async Task TestMockSmb1ResetSmb2EnabledAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task serverTask = ServeConnectionsAsync(listener, cts.Token, (magic, stream) =>
        {
            if (magic == 0xFF)
            {
                // Close immediately without replying (simulates SMBv1 disabled on Windows 10/11)
                return;
            }

            byte[] framed = WrapNetBios(BuildMockSmb2ResponsePayload(0x0311));
            stream.Write(framed, 0, framed.Length);
        });

        SmbProbeOutcome outcome = await SmbProtocolProbe.ProbeHostAsync(IPAddress.Loopback, 1500, cts.Token, port);
        cts.Cancel();
        await IgnoreCancelledAsync(serverTask);

        Assert(outcome.Port445Status == PortStatus.Open, "Port should be Open");
        Assert(outcome.Smb1Status == Smb1Status.Disabled, $"Expected SMB1 Disabled, got {outcome.Smb1Status}");
        Assert(outcome.Smb2Or3Supported == true && outcome.Smb2Or3Dialect == "SMB 3.1.1", "Expected SMB 3.1.1 supported");
    }

    private static async Task TestMockNonSmbServiceAsync()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        Task serverTask = ServeConnectionsAsync(listener, cts.Token, (_, stream) =>
        {
            byte[] garbage = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n\r\n");
            stream.Write(garbage, 0, garbage.Length);
        });

        SmbProbeOutcome outcome = await SmbProtocolProbe.ProbeHostAsync(IPAddress.Loopback, 1500, cts.Token, port);
        cts.Cancel();
        await IgnoreCancelledAsync(serverTask);

        Assert(outcome.Port445Status == PortStatus.Open, "Port should be Open");
        Assert(outcome.Smb1Status == Smb1Status.Unknown, $"Expected SMB1 Unknown for non-SMB service, got {outcome.Smb1Status}");
        Assert(outcome.Smb2Or3Supported == false, "Expected SMB2/3 not supported");
    }

    private static async Task TestClosedPortAsync()
    {
        using var temp = new TcpListener(IPAddress.Loopback, 0);
        temp.Start();
        int closedPort = ((IPEndPoint)temp.LocalEndpoint).Port;
        temp.Stop();

        SmbProbeOutcome outcome = await SmbProtocolProbe.ProbeHostAsync(IPAddress.Loopback, 3500, CancellationToken.None, closedPort);
        Assert(outcome.Port445Status == PortStatus.Closed, $"Expected Closed port, got {outcome.Port445Status}");
    }

    private static async Task TestLoopbackSmokeAsync()
    {
        SmbProbeOutcome outcome = await SmbProtocolProbe.ProbeHostAsync(IPAddress.Loopback, 1500, CancellationToken.None);
        Console.WriteLine($"[INFO] Loopback 445 live check -> Port445={outcome.Port445Status}, SMB1={outcome.Smb1Status}, SMB2/3={outcome.Smb2Or3Supported} ({outcome.Smb2Or3Dialect}), Notes={outcome.Notes}");
    }

    private static async Task ServeConnectionsAsync(
        TcpListener listener,
        CancellationToken ct,
        Action<byte, NetworkStream> handler)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client = await listener.AcceptTcpClientAsync(ct);
            using (client)
            {
                using NetworkStream stream = client.GetStream();
                byte[]? payload = await SmbProtocolProbe.ReadNetBiosPayloadAsync(stream, ct);
                if (payload is { Length: >= 1 })
                {
                    handler(payload[0], stream);
                }
            }
        }
    }

    private static async Task IgnoreCancelledAsync(Task task)
    {
        try
        {
            await task;
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static byte[] WrapNetBios(byte[] payload)
    {
        byte[] packet = new byte[4 + payload.Length];
        packet[0] = 0x00;
        packet[1] = (byte)((payload.Length >> 16) & 0xFF);
        packet[2] = (byte)((payload.Length >> 8) & 0xFF);
        packet[3] = (byte)(payload.Length & 0xFF);
        Buffer.BlockCopy(payload, 0, packet, 4, payload.Length);
        return packet;
    }

    private static byte[] BuildMockSmb1ResponsePayload(ushort dialectIndex, uint ntStatus)
    {
        byte[] payload = new byte[37];
        payload[0] = 0xFF;
        payload[1] = (byte)'S';
        payload[2] = (byte)'M';
        payload[3] = (byte)'B';
        payload[4] = 0x72;
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(5, 4), ntStatus);
        payload[32] = 1; // WordCount
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(33, 2), dialectIndex);
        return payload;
    }

    private static byte[] BuildMockSmb2ResponsePayload(ushort dialectRevision)
    {
        byte[] payload = new byte[128];
        payload[0] = 0xFE;
        payload[1] = (byte)'S';
        payload[2] = (byte)'M';
        payload[3] = (byte)'B';
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(4, 2), 64); // Header StructureSize
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(12, 2), 0); // NEGOTIATE
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(64, 2), 65); // Response StructureSize
        BinaryPrimitives.WriteUInt16LittleEndian(payload.AsSpan(68, 2), dialectRevision);
        return payload;
    }
}
