using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Smb1Scanner.Services;

public static class IpRangeParser
{
    public const int DefaultMaxHosts = 65536;

    public static IReadOnlyList<IPAddress> Parse(string input, int maxHosts = DefaultMaxHosts)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            throw new FormatException("請輸入目標網段或 IP 位址。");
        }

        if (maxHosts <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxHosts), "最大主機數必須大於 0。");
        }

        string trimmed = input.Trim();

        if (trimmed.Contains('/'))
        {
            return ParseCidr(trimmed, maxHosts);
        }

        if (trimmed.Contains('-'))
        {
            return ParseRange(trimmed, maxHosts);
        }

        IPAddress singleIp = ParseIpv4(trimmed, "無效的 IPv4 位址格式。");
        return new[] { singleIp };
    }

    public static uint ToUInt32(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("僅支援 IPv4 位址。", nameof(ip));
        }

        Span<byte> bytes = stackalloc byte[4];
        if (!ip.TryWriteBytes(bytes, out _))
        {
            throw new ArgumentException("無法讀取 IPv4 位址位元組。", nameof(ip));
        }

        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    public static IPAddress FromUInt32(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return new IPAddress(bytes);
    }

    public static string? TryGetDefaultLocalCidr()
    {
        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                {
                    continue;
                }

                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                IPInterfaceProperties props = nic.GetIPProperties();
                if (props.GatewayAddresses.Count == 0)
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation unicast in props.UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily != AddressFamily.InterNetwork)
                    {
                        continue;
                    }

                    int prefix = unicast.PrefixLength;
                    if (prefix < 22 || prefix > 30)
                    {
                        prefix = 24;
                    }

                    uint mask = ~0u << (32 - prefix);
                    uint network = ToUInt32(unicast.Address) & mask;
                    return $"{FromUInt32(network)}/{prefix}";
                }
            }

            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation unicast in nic.GetIPProperties().UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily != AddressFamily.InterNetwork)
                    {
                        continue;
                    }

                    int prefix = unicast.PrefixLength;
                    if (prefix < 22 || prefix > 30)
                    {
                        prefix = 24;
                    }

                    uint mask = ~0u << (32 - prefix);
                    uint network = ToUInt32(unicast.Address) & mask;
                    return $"{FromUInt32(network)}/{prefix}";
                }
            }
        }
        catch
        {
            // Ignore network enumeration failures and fall back to default placeholder.
        }

        return null;
    }

    private static IReadOnlyList<IPAddress> ParseCidr(string input, int maxHosts)
    {
        string[] parts = input.Split('/');
        if (parts.Length != 2)
        {
            throw new FormatException("CIDR 格式錯誤，請使用如 192.168.0.1/24 的格式。");
        }

        IPAddress ip = ParseIpv4(parts[0].Trim(), "CIDR 中的 IPv4 位址格式無效。");
        if (!int.TryParse(parts[1].Trim(), out int prefix) || prefix < 0 || prefix > 32)
        {
            throw new FormatException("CIDR 子網路遮罩長度必須介於 0 到 32 之間。");
        }

        uint ipUint = ToUInt32(ip);
        uint mask = prefix == 0 ? 0u : ~0u << (32 - prefix);
        uint network = ipUint & mask;
        uint broadcast = network | ~mask;

        uint start;
        uint end;
        if (prefix == 32)
        {
            start = ipUint;
            end = ipUint;
        }
        else if (prefix == 31)
        {
            start = network;
            end = broadcast;
        }
        else
        {
            start = network + 1;
            end = broadcast - 1;
        }

        return EnumerateRange(start, end, maxHosts);
    }

    private static IReadOnlyList<IPAddress> ParseRange(string input, int maxHosts)
    {
        string[] parts = input.Split('-');
        if (parts.Length != 2)
        {
            throw new FormatException("IP 區間格式錯誤，請使用如 192.168.0.1-192.168.0.254 或 192.168.0.1-254 的格式。");
        }

        string startText = parts[0].Trim();
        string endText = parts[1].Trim();

        IPAddress startIp = ParseIpv4(startText, "起始 IPv4 位址格式無效。");
        IPAddress endIp;

        if (byte.TryParse(endText, out byte lastOctet))
        {
            byte[] startBytes = startIp.GetAddressBytes();
            endIp = new IPAddress(new[] { startBytes[0], startBytes[1], startBytes[2], lastOctet });
        }
        else if (IsDottedIpv4(endText) && IPAddress.TryParse(endText, out IPAddress? parsedEnd) && parsedEnd.AddressFamily == AddressFamily.InterNetwork)
        {
            endIp = parsedEnd;
        }
        else
        {
            throw new FormatException("結束 IP 位址格式無效，請輸入完整 IPv4 或最後一碼 (0-255)。");
        }

        uint startUint = ToUInt32(startIp);
        uint endUint = ToUInt32(endIp);
        if (startUint > endUint)
        {
            throw new FormatException("起始 IP 不可大於結束 IP。");
        }

        return EnumerateRange(startUint, endUint, maxHosts);
    }

    private static IReadOnlyList<IPAddress> EnumerateRange(uint start, uint end, int maxHosts)
    {
        ulong count = (ulong)end - start + 1;
        if (count > (ulong)maxHosts)
        {
            throw new FormatException($"目標範圍過大（{count:N0} 個 IP），單次掃描上限為 {maxHosts:N0} 個 IP。");
        }

        var list = new List<IPAddress>((int)count);
        for (ulong current = start; current <= end; current++)
        {
            list.Add(FromUInt32((uint)current));
        }

        return list;
    }

    private static IPAddress ParseIpv4(string text, string errorMessage)
    {
        if (!IsDottedIpv4(text) || !IPAddress.TryParse(text, out IPAddress? ip) || ip.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new FormatException(errorMessage);
        }

        return ip;
    }

    private static bool IsDottedIpv4(string text)
    {
        int dotCount = 0;
        foreach (char c in text)
        {
            if (c == '.')
            {
                dotCount++;
            }
        }

        return dotCount == 3;
    }
}
