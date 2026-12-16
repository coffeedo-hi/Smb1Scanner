using System.Net;

namespace Smb1Scanner.Models;

public enum PortStatus
{
    Open,
    Closed,
    TimedOut,
    Error
}

public enum Smb1Status
{
    Enabled,
    Disabled,
    Unknown
}

public enum ScanFilterMode
{
    Port445OpenOnly,
    Smb1EnabledOnly,
    All
}

public sealed class ScanResult
{
    public required IPAddress IpAddress { get; init; }
    public required uint IpNumeric { get; init; }
    public required string IpString { get; init; }
    public string Hostname { get; init; } = string.Empty;
    public required PortStatus Port445Status { get; init; }
    public required Smb1Status Smb1Status { get; init; }
    public string? Smb1Dialect { get; init; }
    public bool? Smb2Or3Supported { get; init; }
    public string? Smb2Or3Dialect { get; init; }
    public long? ResponseTimeMs { get; init; }
    public string Notes { get; init; } = string.Empty;

    public string Port445Display => Port445Status switch
    {
        PortStatus.Open => "開啟",
        PortStatus.Closed => "關閉",
        PortStatus.TimedOut => "逾時",
        PortStatus.Error => "錯誤",
        _ => "未知"
    };

    public string Smb1Display
    {
        get
        {
            if (Port445Status != PortStatus.Open)
            {
                return "-";
            }

            return Smb1Status switch
            {
                Smb1Status.Enabled => "開啟",
                Smb1Status.Disabled => "未開啟",
                _ => "未知"
            };
        }
    }

    public string Smb2Or3Display
    {
        get
        {
            if (Port445Status != PortStatus.Open)
            {
                return "-";
            }

            if (Smb2Or3Supported == true)
            {
                return string.IsNullOrEmpty(Smb2Or3Dialect) ? "支援" : $"支援 ({Smb2Or3Dialect})";
            }

            if (Smb2Or3Supported == false)
            {
                return "未支援";
            }

            return "未知";
        }
    }

    public string ResponseTimeDisplay => ResponseTimeMs.HasValue ? ResponseTimeMs.Value.ToString() : "-";
}
