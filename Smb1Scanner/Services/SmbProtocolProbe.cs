using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using Smb1Scanner.Models;

namespace Smb1Scanner.Services;

public sealed record SmbProbeOutcome(
    PortStatus Port445Status,
    Smb1Status Smb1Status,
    string? Smb1Dialect,
    bool? Smb2Or3Supported,
    string? Smb2Or3Dialect,
    long? ResponseTimeMs,
    string Notes);

public static class SmbProtocolProbe
{
    public const int DefaultSmbPort = 445;

    public static readonly string[] Smb1Dialects =
    {
        "PC NETWORK PROGRAM 1.0",
        "LANMAN1.0",
        "Windows for Workgroups 3.1a",
        "LM1.2X002",
        "LANMAN2.1",
        "NT LM 0.12"
    };

    public static byte[] BuildSmb1NegotiateRequest()
    {
        int dialectDataLength = 0;
        foreach (string dialect in Smb1Dialects)
        {
            dialectDataLength += 1 + Encoding.ASCII.GetByteCount(dialect) + 1;
        }

        const int smbHeaderLength = 32;
        const int wordCountLength = 1;
        const int byteCountFieldLength = 2;
        int smbPayloadLength = smbHeaderLength + wordCountLength + byteCountFieldLength + dialectDataLength;

        byte[] packet = new byte[4 + smbPayloadLength];

        // NetBIOS Session Service header (Session Message = 0x00, 24-bit big-endian length)
        packet[0] = 0x00;
        packet[1] = (byte)((smbPayloadLength >> 16) & 0xFF);
        packet[2] = (byte)((smbPayloadLength >> 8) & 0xFF);
        packet[3] = (byte)(smbPayloadLength & 0xFF);

        // 32-byte SMB1 Header
        int offset = 4;
        packet[offset + 0] = 0xFF;
        packet[offset + 1] = (byte)'S';
        packet[offset + 2] = (byte)'M';
        packet[offset + 3] = (byte)'B';
        packet[offset + 4] = 0x72; // SMB_COM_NEGOTIATE
        // Status [5..8] = 0x00000000
        packet[offset + 9] = 0x18; // Flags: Canonicalized pathnames + Case insensitive
        packet[offset + 10] = 0x43; // Flags2 LE (0xC843): LongNames, EAs, IsLongName, ExtendedSecurity, NtStatus, Unicode
        packet[offset + 11] = 0xC8;
        // PIDHigh [12..13], Signature [14..21], Reserved [22..23] = 0
        packet[offset + 24] = 0xFF; // TID = 0xFFFF
        packet[offset + 25] = 0xFF;
        packet[offset + 26] = 0xFE; // PID = 0xFFFE
        packet[offset + 27] = 0xFF;
        // UID [28..29] = 0, MID [30..31] = 0

        // Parameter block
        int paramOffset = offset + smbHeaderLength;
        packet[paramOffset] = 0x00; // WordCount = 0

        // Data block
        int dataOffset = paramOffset + 1;
        BinaryPrimitives.WriteUInt16LittleEndian(packet.AsSpan(dataOffset, 2), (ushort)dialectDataLength);

        int cursor = dataOffset + 2;
        foreach (string dialect in Smb1Dialects)
        {
            packet[cursor++] = 0x02; // Dialect buffer format
            int written = Encoding.ASCII.GetBytes(dialect, packet.AsSpan(cursor));
            cursor += written;
            packet[cursor++] = 0x00;
        }

        return packet;
    }

    public static (Smb1Status Status, string? Dialect, bool SawSmb2Header, string Note) ParseSmb1NegotiateResponse(
        ReadOnlySpan<byte> payload)
    {
        if (payload.Length >= 4 &&
            payload[0] == 0xFE &&
            payload[1] == (byte)'S' &&
            payload[2] == (byte)'M' &&
            payload[3] == (byte)'B')
        {
            return (Smb1Status.Disabled, null, true, "伺服器僅以 SMB2/3 回應");
        }

        if (payload.Length >= 35 &&
            payload[0] == 0xFF &&
            payload[1] == (byte)'S' &&
            payload[2] == (byte)'M' &&
            payload[3] == (byte)'B')
        {
            byte command = payload[4];
            uint ntStatus = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(5, 4));
            byte wordCount = payload[32];

            if (command == 0x72 && ntStatus == 0 && wordCount >= 1)
            {
                ushort dialectIndex = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(33, 2));
                if (dialectIndex != 0xFFFF && dialectIndex < Smb1Dialects.Length)
                {
                    string selected = Smb1Dialects[dialectIndex];
                    return (Smb1Status.Enabled, selected, false, $"SMBv1 協商成功 ({selected})");
                }

                return (Smb1Status.Disabled, null, false, "伺服器拒絕所有 SMBv1 Dialect");
            }

            return (Smb1Status.Disabled, null, false, $"SMBv1 協商被拒 (0x{ntStatus:X8})");
        }

        return (Smb1Status.Unknown, null, false, "非標準 SMB 回應");
    }

    public static byte[] BuildSmb2NegotiateRequest()
    {
        const int smb2PayloadLength = 158;
        byte[] packet = new byte[4 + smb2PayloadLength];

        // NetBIOS Session Service header
        packet[0] = 0x00;
        packet[1] = 0x00;
        packet[2] = 0x00;
        packet[3] = (byte)smb2PayloadLength;

        Span<byte> smb = packet.AsSpan(4);

        // 0..63: 64-byte SMB2 Header
        smb[0] = 0xFE;
        smb[1] = (byte)'S';
        smb[2] = (byte)'M';
        smb[3] = (byte)'B';
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(4, 2), 64); // StructureSize
        // CreditCharge [6..7] = 0
        // Status [8..11] = 0
        // Command [12..13] = 0 (NEGOTIATE)
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(14, 2), 1); // CreditRequest

        // 64..99: 36-byte SMB2 NEGOTIATE Request Body
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(64, 2), 36); // StructureSize
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(66, 2), 5);  // DialectCount
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(68, 2), 1);  // SecurityMode (signing enabled)
        // Reserved [70..71] = 0
        // Capabilities [72..75] = 0
        RandomNumberGenerator.Fill(smb.Slice(76, 16)); // ClientGuid
        BinaryPrimitives.WriteUInt32LittleEndian(smb.Slice(92, 4), 112); // NegotiateContextOffset (from SMB2 header start)
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(96, 2), 1);   // NegotiateContextCount
        // Reserved2 [98..99] = 0

        // 100..109: 5 Dialects
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(100, 2), 0x0202);
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(102, 2), 0x0210);
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(104, 2), 0x0300);
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(106, 2), 0x0302);
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(108, 2), 0x0311);
        // 110..111: 2-byte zero padding to align context at offset 112 (8-byte aligned)

        // 112..119: NegotiateContext Header (SMB2_PREAUTH_INTEGRITY_CAPABILITIES)
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(112, 2), 0x0001); // ContextType
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(114, 2), 38);     // DataLength
        // Reserved [116..119] = 0

        // 120..157: Preauth Integrity Capabilities Data (38 bytes)
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(120, 2), 1);      // HashAlgorithmCount
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(122, 2), 32);     // SaltLength
        BinaryPrimitives.WriteUInt16LittleEndian(smb.Slice(124, 2), 0x0001); // SHA-512
        RandomNumberGenerator.Fill(smb.Slice(126, 32)); // 32-byte random Salt

        return packet;
    }

    public static (bool Supported, string? Dialect, string Note) ParseSmb2NegotiateResponse(
        ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 70 ||
            payload[0] != 0xFE ||
            payload[1] != (byte)'S' ||
            payload[2] != (byte)'M' ||
            payload[3] != (byte)'B')
        {
            return (false, null, "非標準 SMB2 回應");
        }

        uint status = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(8, 4));
        ushort command = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(12, 2));
        ushort structSize = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(64, 2));

        if (command == 0 && status == 0 && structSize == 65)
        {
            ushort dialectRevision = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(68, 2));
            string dialectName = dialectRevision switch
            {
                0x0202 => "SMB 2.0.2",
                0x0210 => "SMB 2.1",
                0x0300 => "SMB 3.0",
                0x0302 => "SMB 3.0.2",
                0x0311 => "SMB 3.1.1",
                0x02FF => "SMB 2.x",
                _ => $"SMB 0x{dialectRevision:X4}"
            };

            return (true, dialectName, string.Empty);
        }

        return (false, null, $"SMB2 回應狀態 0x{status:X8}");
    }

    public static async Task<byte[]?> ReadNetBiosPayloadAsync(NetworkStream stream, CancellationToken ct)
    {
        byte[] header = new byte[4];
        int headerRead = 0;

        while (headerRead < 4)
        {
            int n = await stream.ReadAsync(header.AsMemory(headerRead, 4 - headerRead), ct).ConfigureAwait(false);
            if (n == 0)
            {
                if (headerRead == 0)
                {
                    return null;
                }

                throw new EndOfStreamException("NetBIOS 標頭讀取未完成即斷線。");
            }

            headerRead += n;
        }

        if (header[0] != 0x00)
        {
            throw new InvalidDataException($"非預期的 NetBIOS 訊息類型: 0x{header[0]:X2}");
        }

        int payloadLength = (header[1] << 16) | (header[2] << 8) | header[3];
        if (payloadLength <= 0 || payloadLength > 65536)
        {
            throw new InvalidDataException($"無效的 NetBIOS 封包長度: {payloadLength}");
        }

        byte[] payload = new byte[payloadLength];
        int totalRead = 0;

        while (totalRead < payloadLength)
        {
            int n = await stream.ReadAsync(payload.AsMemory(totalRead, payloadLength - totalRead), ct).ConfigureAwait(false);
            if (n == 0)
            {
                throw new EndOfStreamException("SMB 回應資料讀取未完成即斷線。");
            }

            totalRead += n;
        }

        return payload;
    }

    public static async Task<SmbProbeOutcome> ProbeHostAsync(
        IPAddress ip,
        int timeoutMs,
        CancellationToken ct,
        int port = DefaultSmbPort)
    {
        var sw = Stopwatch.StartNew();
        using var connectClient = new TcpClient(ip.AddressFamily);

        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(timeoutMs);
            await connectClient.ConnectAsync(ip, port, connectCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return new SmbProbeOutcome(PortStatus.TimedOut, Smb1Status.Unknown, null, null, null, null, "TCP 連線逾時");
        }
        catch (SocketException ex)
        {
            PortStatus status = MapSocketErrorToPortStatus(ex.SocketErrorCode);
            string note = status switch
            {
                PortStatus.TimedOut => "TCP 連線逾時",
                PortStatus.Closed => string.Empty,
                _ => $"連線錯誤 ({ex.SocketErrorCode})"
            };
            return new SmbProbeOutcome(status, Smb1Status.Unknown, null, null, null, null, note);
        }
        catch (Exception ex)
        {
            return new SmbProbeOutcome(PortStatus.Error, Smb1Status.Unknown, null, null, null, null, ex.Message);
        }

        sw.Stop();
        long responseTimeMs = sw.ElapsedMilliseconds;

        Smb1Status smb1Status = Smb1Status.Unknown;
        string? smb1Dialect = null;
        bool smb1ResetOrEof = false;
        string smb1Note = string.Empty;

        try
        {
            using (connectClient)
            {
                connectClient.NoDelay = true;
                using NetworkStream stream = connectClient.GetStream();
                using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                probeCts.CancelAfter(timeoutMs);

                byte[] smb1Request = BuildSmb1NegotiateRequest();
                await stream.WriteAsync(smb1Request, probeCts.Token).ConfigureAwait(false);
                await stream.FlushAsync(probeCts.Token).ConfigureAwait(false);

                byte[]? responsePayload = await ReadNetBiosPayloadAsync(stream, probeCts.Token).ConfigureAwait(false);
                if (responsePayload is null)
                {
                    smb1ResetOrEof = true;
                    smb1Status = Smb1Status.Disabled;
                    smb1Note = "連線關閉 (SMBv1 已停用)";
                }
                else
                {
                    (Smb1Status status, string? dialect, _, string note) = ParseSmb1NegotiateResponse(responsePayload);
                    smb1Status = status;
                    smb1Dialect = dialect;
                    smb1Note = note;
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            smb1Status = Smb1Status.Unknown;
            smb1Note = "SMBv1 探測逾時";
        }
        catch (EndOfStreamException)
        {
            smb1ResetOrEof = true;
            smb1Status = Smb1Status.Disabled;
            smb1Note = "連線關閉 (SMBv1 已停用)";
        }
        catch (IOException ex) when (ex.InnerException is SocketException sockEx &&
                                     sockEx.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionAborted or SocketError.Shutdown)
        {
            smb1ResetOrEof = true;
            smb1Status = Smb1Status.Disabled;
            smb1Note = "連線重設 (SMBv1 已停用)";
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionAborted or SocketError.Shutdown)
        {
            smb1ResetOrEof = true;
            smb1Status = Smb1Status.Disabled;
            smb1Note = "連線重設 (SMBv1 已停用)";
        }
        catch (InvalidDataException ex)
        {
            smb1Status = Smb1Status.Unknown;
            smb1Note = ex.Message;
        }
        catch (Exception ex)
        {
            smb1Status = Smb1Status.Unknown;
            smb1Note = $"SMBv1 探測異常: {ex.Message}";
        }

        (bool? smb2Supported, string? smb2Dialect, string smb2Note) = await ProbeSmb2Async(ip, port, timeoutMs, ct).ConfigureAwait(false);

        if (smb1ResetOrEof)
        {
            if (smb2Supported == true)
            {
                smb1Status = Smb1Status.Disabled;
                smb1Note = "SMBv1 已停用";
            }
            else
            {
                smb1Status = Smb1Status.Unknown;
                smb1Note = "Port 開啟但未收到有效 SMB 回應";
            }
        }
        else if (smb1Status == Smb1Status.Unknown && smb2Supported != true && !string.IsNullOrEmpty(smb2Note))
        {
            if (string.IsNullOrEmpty(smb1Note))
            {
                smb1Note = smb2Note;
            }
        }

        return new SmbProbeOutcome(
            PortStatus.Open,
            smb1Status,
            smb1Dialect,
            smb2Supported,
            smb2Dialect,
            responseTimeMs,
            smb1Note);
    }

    private static async Task<(bool? Supported, string? Dialect, string Note)> ProbeSmb2Async(
        IPAddress ip,
        int port,
        int timeoutMs,
        CancellationToken ct)
    {
        try
        {
            using var client = new TcpClient(ip.AddressFamily);
            client.NoDelay = true;

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);

            await client.ConnectAsync(ip, port, cts.Token).ConfigureAwait(false);
            using NetworkStream stream = client.GetStream();

            byte[] request = BuildSmb2NegotiateRequest();
            await stream.WriteAsync(request, cts.Token).ConfigureAwait(false);
            await stream.FlushAsync(cts.Token).ConfigureAwait(false);

            byte[]? response = await ReadNetBiosPayloadAsync(stream, cts.Token).ConfigureAwait(false);
            if (response is null)
            {
                return (false, null, "SMB2 探測未收到回應");
            }

            (bool supported, string? dialect, string note) = ParseSmb2NegotiateResponse(response);
            return (supported, dialect, note);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return (null, null, "SMB2 探測逾時");
        }
        catch (Exception ex) when (ex is IOException or SocketException or InvalidDataException)
        {
            return (false, null, "未取得有效 SMB2 回應");
        }
    }

    private static PortStatus MapSocketErrorToPortStatus(SocketError error) => error switch
    {
        SocketError.TimedOut => PortStatus.TimedOut,
        SocketError.ConnectionRefused => PortStatus.Closed,
        SocketError.HostUnreachable => PortStatus.Closed,
        SocketError.NetworkUnreachable => PortStatus.Closed,
        _ => PortStatus.Error
    };
}
