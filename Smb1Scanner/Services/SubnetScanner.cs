using System.Net;
using Smb1Scanner.Models;

namespace Smb1Scanner.Services;

public static class SubnetScanner
{
    public static async Task ScanAsync(
        IReadOnlyList<IPAddress> targets,
        int timeoutMs,
        int maxConcurrency,
        Action<ScanResult> onHostScanned,
        CancellationToken ct)
    {
        var options = new ParallelOptions
        {
            MaxDegreeOfParallelism = maxConcurrency,
            CancellationToken = ct
        };

        await Parallel.ForEachAsync(targets, options, async (ip, token) =>
        {
            SmbProbeOutcome outcome = await SmbProtocolProbe.ProbeHostAsync(ip, timeoutMs, token).ConfigureAwait(false);

            string hostname = string.Empty;
            if (outcome.Port445Status == PortStatus.Open)
            {
                hostname = await ResolveHostnameAsync(ip, Math.Min(timeoutMs, 1500), token).ConfigureAwait(false);
            }

            var result = new ScanResult
            {
                IpAddress = ip,
                IpNumeric = IpRangeParser.ToUInt32(ip),
                IpString = ip.ToString(),
                Hostname = hostname,
                Port445Status = outcome.Port445Status,
                Smb1Status = outcome.Smb1Status,
                Smb1Dialect = outcome.Smb1Dialect,
                Smb2Or3Supported = outcome.Smb2Or3Supported,
                Smb2Or3Dialect = outcome.Smb2Or3Dialect,
                ResponseTimeMs = outcome.ResponseTimeMs,
                Notes = outcome.Notes
            };

            onHostScanned(result);
        }).ConfigureAwait(false);
    }

    private static async Task<string> ResolveHostnameAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        try
        {
            using var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            dnsCts.CancelAfter(timeoutMs);

            IPHostEntry entry = await Dns.GetHostEntryAsync(ip).WaitAsync(dnsCts.Token).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(entry.HostName) &&
                !string.Equals(entry.HostName, ip.ToString(), StringComparison.OrdinalIgnoreCase))
            {
                return entry.HostName;
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Reverse DNS lookup failed or timed out; leave hostname empty.
        }

        return string.Empty;
    }
}
