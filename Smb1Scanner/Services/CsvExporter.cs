using System.Text;
using Smb1Scanner.Models;

namespace Smb1Scanner.Services;

public static class CsvExporter
{
    public static void Export(string filePath, IEnumerable<ScanResult> results)
    {
        var encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true);
        using var writer = new StreamWriter(filePath, append: false, encoding);

        writer.WriteLine("IP 位址,主機名稱,Port 445 狀態,SMB 1.0 狀態,SMB 2/3 狀態,回應時間 (ms),備註");

        foreach (ScanResult r in results)
        {
            string line = string.Join(",",
                EscapeCsvField(r.IpString),
                EscapeCsvField(r.Hostname),
                EscapeCsvField(r.Port445Display),
                EscapeCsvField(r.Smb1Display),
                EscapeCsvField(r.Smb2Or3Display),
                EscapeCsvField(r.ResponseTimeDisplay),
                EscapeCsvField(r.Notes));
            writer.WriteLine(line);
        }
    }

    public static string EscapeCsvField(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        bool mustQuote = value.Contains(',') || value.Contains('"') || value.Contains('\r') || value.Contains('\n');
        if (!mustQuote)
        {
            return value;
        }

        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }
}
