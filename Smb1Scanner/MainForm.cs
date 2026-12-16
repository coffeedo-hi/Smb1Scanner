using System.Collections.Concurrent;
using System.Net;
using Smb1Scanner.Models;
using Smb1Scanner.Services;

namespace Smb1Scanner;

public sealed class MainForm : Form
{
    private readonly TextBox _txtTarget;
    private readonly NumericUpDown _numTimeout;
    private readonly NumericUpDown _numConcurrency;
    private readonly Button _btnStart;
    private readonly Button _btnStop;
    private readonly ComboBox _cmbFilter;
    private readonly Label _lblSummary;
    private readonly Button _btnExport;
    private readonly ProgressBar _progressBar;
    private readonly DoubleBufferedDataGridView _grid;
    private readonly System.Windows.Forms.Timer _uiTimer;

    private readonly List<ScanResult> _allResults = new();
    private readonly ConcurrentQueue<ScanResult> _pendingQueue = new();

    private CancellationTokenSource? _scanCts;
    private int _totalTargets;
    private int _scannedCount;
    private int _port445OpenCount;
    private int _smb1EnabledCount;
    private bool _isScanning;
    private int _sortColumnIndex = 0;
    private SortOrder _sortOrder = SortOrder.Ascending;

    public MainForm()
    {
        Text = "SMB 1.0 網段掃描工具";
        Icon = TryLoadAppIcon();
        StartPosition = FormStartPosition.CenterScreen;
        Size = new Size(1050, 650);
        MinimumSize = new Size(860, 520);
        Font = new Font("Microsoft JhengHei UI", 9.5f);

        var rootLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 5,
            Padding = new Padding(12, 12, 12, 6)
        };
        rootLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        rootLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        rootLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 22));
        rootLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        rootLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        // Row 0: Scan inputs
        var inputPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            WrapContents = true,
            FlowDirection = FlowDirection.LeftToRight,
            Margin = new Padding(0, 0, 0, 8)
        };

        var lblTarget = new Label
        {
            Text = "目標網段 / IP:",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 4, 0)
        };

        _txtTarget = new TextBox
        {
            Width = 260,
            PlaceholderText = "例如: 192.168.0.1/24 或 192.168.0.1-254",
            Text = IpRangeParser.TryGetDefaultLocalCidr() ?? "192.168.0.1/24",
            Margin = new Padding(0, 2, 12, 0)
        };
        _txtTarget.KeyDown += TxtTarget_KeyDown;

        var lblTimeout = new Label
        {
            Text = "逾時 (ms):",
            AutoSize = true,
            Margin = new Padding(0, 6, 4, 0)
        };

        _numTimeout = new NumericUpDown
        {
            Minimum = 200,
            Maximum = 10000,
            Increment = 100,
            Value = 1500,
            Width = 80,
            Margin = new Padding(0, 2, 12, 0)
        };

        var lblConcurrency = new Label
        {
            Text = "併發數:",
            AutoSize = true,
            Margin = new Padding(0, 6, 4, 0)
        };

        _numConcurrency = new NumericUpDown
        {
            Minimum = 1,
            Maximum = 256,
            Increment = 8,
            Value = 64,
            Width = 70,
            Margin = new Padding(0, 2, 16, 0)
        };

        _btnStart = new Button
        {
            Text = "開始掃描",
            AutoSize = true,
            Padding = new Padding(10, 2, 10, 2),
            Margin = new Padding(0, 0, 6, 0)
        };
        _btnStart.Click += BtnStart_Click;

        _btnStop = new Button
        {
            Text = "停止掃描",
            AutoSize = true,
            Padding = new Padding(10, 2, 10, 2),
            Enabled = false,
            Margin = new Padding(0)
        };
        _btnStop.Click += BtnStop_Click;

        inputPanel.Controls.AddRange(new Control[]
        {
            lblTarget, _txtTarget,
            lblTimeout, _numTimeout,
            lblConcurrency, _numConcurrency,
            _btnStart, _btnStop
        });

        // Row 1: Filter & Export Bar
        var barPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 4,
            RowCount = 1,
            Margin = new Padding(0, 0, 0, 8)
        };
        barPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        barPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        barPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        barPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var lblFilter = new Label
        {
            Text = "顯示篩選:",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 6, 0)
        };

        _cmbFilter = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Width = 190,
            Margin = new Padding(0, 2, 14, 0)
        };
        _cmbFilter.Items.AddRange(new object[]
        {
            "僅顯示 Port 445 開啟",
            "僅顯示 SMB 1.0 開啟",
            "顯示全部 IP"
        });
        _cmbFilter.SelectedIndex = 0;
        _cmbFilter.SelectedIndexChanged += CmbFilter_SelectedIndexChanged;

        _lblSummary = new Label
        {
            Text = "就緒  |  進度: 0 / 0  |  Port 445 開啟: 0  |  SMB 1.0 開啟: 0",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 12, 0)
        };

        _btnExport = new Button
        {
            Text = "匯出 CSV",
            AutoSize = true,
            Padding = new Padding(10, 2, 10, 2),
            Enabled = false,
            Anchor = AnchorStyles.Right,
            Margin = new Padding(0)
        };
        _btnExport.Click += BtnExport_Click;

        barPanel.Controls.Add(lblFilter, 0, 0);
        barPanel.Controls.Add(_cmbFilter, 1, 0);
        barPanel.Controls.Add(_lblSummary, 2, 0);
        barPanel.Controls.Add(_btnExport, 3, 0);

        // Row 2: Progress Bar
        _progressBar = new ProgressBar
        {
            Dock = DockStyle.Fill,
            Style = ProgressBarStyle.Continuous,
            Margin = new Padding(0, 0, 0, 8)
        };

        // Row 3: Results Grid
        _grid = new DoubleBufferedDataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            MultiSelect = false,
            RowHeadersVisible = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = SystemColors.Window,
            BorderStyle = BorderStyle.Fixed3D
        };
        ConfigureGridColumns();
        _grid.ColumnHeaderMouseClick += Grid_ColumnHeaderMouseClick;

        // Row 4: Bottom-left author signature
        var lblAuthor = new Label
        {
            Name = "lblAuthor",
            Text = "by ㄚ龍ㄟ唉製作",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            ForeColor = Color.DimGray,
            Font = new Font("Microsoft JhengHei UI", 8.5f),
            Margin = new Padding(2, 6, 0, 0)
        };

        rootLayout.Controls.Add(inputPanel, 0, 0);
        rootLayout.Controls.Add(barPanel, 0, 1);
        rootLayout.Controls.Add(_progressBar, 0, 2);
        rootLayout.Controls.Add(_grid, 0, 3);
        rootLayout.Controls.Add(lblAuthor, 0, 4);

        Controls.Add(rootLayout);

        _uiTimer = new System.Windows.Forms.Timer { Interval = 100 };
        _uiTimer.Tick += UiTimer_Tick;

        FormClosing += MainForm_FormClosing;
    }

    private void ConfigureGridColumns()
    {
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = "colIp",
            HeaderText = "IP 位址",
            FillWeight = 16,
            MinimumWidth = 115,
            SortMode = DataGridViewColumnSortMode.Programmatic
        });
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = "colHost",
            HeaderText = "主機名稱",
            FillWeight = 20,
            MinimumWidth = 120,
            SortMode = DataGridViewColumnSortMode.Programmatic
        });
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = "colPort445",
            HeaderText = "Port 445",
            FillWeight = 10,
            MinimumWidth = 80,
            SortMode = DataGridViewColumnSortMode.Programmatic
        });
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = "colSmb1",
            HeaderText = "SMB 1.0",
            FillWeight = 11,
            MinimumWidth = 85,
            SortMode = DataGridViewColumnSortMode.Programmatic
        });
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = "colSmb2",
            HeaderText = "SMB 2/3",
            FillWeight = 16,
            MinimumWidth = 115,
            SortMode = DataGridViewColumnSortMode.Programmatic
        });
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = "colLatency",
            HeaderText = "回應時間 (ms)",
            FillWeight = 11,
            MinimumWidth = 95,
            SortMode = DataGridViewColumnSortMode.Programmatic
        });
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = "colNotes",
            HeaderText = "備註",
            FillWeight = 26,
            MinimumWidth = 150,
            SortMode = DataGridViewColumnSortMode.Programmatic
        });
    }

    private void TxtTarget_KeyDown(object? sender, KeyEventArgs e)
    {
        if (e.KeyCode == Keys.Enter && !_isScanning)
        {
            e.SuppressKeyPress = true;
            BtnStart_Click(sender, EventArgs.Empty);
        }
    }

    private async void BtnStart_Click(object? sender, EventArgs e)
    {
        if (_isScanning)
        {
            return;
        }

        IReadOnlyList<IPAddress> targets;
        try
        {
            targets = IpRangeParser.Parse(_txtTarget.Text);
        }
        catch (FormatException ex)
        {
            MessageBox.Show(this, ex.Message, "輸入格式錯誤", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            _txtTarget.Focus();
            _txtTarget.SelectAll();
            return;
        }

        int timeoutMs = (int)_numTimeout.Value;
        int maxConcurrency = (int)_numConcurrency.Value;

        ResetForNewScan(targets.Count);
        SetScanningUiState(true);

        _scanCts = new CancellationTokenSource();
        CancellationToken ct = _scanCts.Token;

        _uiTimer.Start();

        bool wasCancelled = false;
        try
        {
            await SubnetScanner.ScanAsync(
                targets,
                timeoutMs,
                maxConcurrency,
                result => _pendingQueue.Enqueue(result),
                ct);
        }
        catch (OperationCanceledException)
        {
            wasCancelled = true;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"掃描過程發生錯誤: {ex.Message}", "掃描錯誤", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            _uiTimer.Stop();
            DrainPendingQueue(rebuildAll: false);

            _sortColumnIndex = 0;
            _sortOrder = SortOrder.Ascending;
            RebuildGridRows();

            SetScanningUiState(false);
            string stateText = wasCancelled ? "已停止" : "掃描完成";
            UpdateSummaryLabel(stateText);

            _scanCts?.Dispose();
            _scanCts = null;
        }
    }

    private void BtnStop_Click(object? sender, EventArgs e)
    {
        if (_scanCts is not null && !_scanCts.IsCancellationRequested)
        {
            _btnStop.Enabled = false;
            UpdateSummaryLabel("正在停止...");
            _scanCts.Cancel();
        }
    }

    private void CmbFilter_SelectedIndexChanged(object? sender, EventArgs e)
    {
        RebuildGridRows();
        UpdateExportButtonState();
    }

    private void BtnExport_Click(object? sender, EventArgs e)
    {
        List<ScanResult> rowsToExport = GetCurrentlyDisplayedResults();
        if (rowsToExport.Count == 0)
        {
            MessageBox.Show(this, "目前篩選條件下沒有可匯出的資料。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        using var dialog = new SaveFileDialog
        {
            Title = "匯出掃描結果",
            Filter = "CSV 檔案 (*.csv)|*.csv",
            DefaultExt = "csv",
            FileName = $"smb1_scan_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            CsvExporter.Export(dialog.FileName, rowsToExport);
            MessageBox.Show(this, $"已匯出 {rowsToExport.Count} 筆資料至：\n{dialog.FileName}", "匯出完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"匯出 CSV 失敗: {ex.Message}", "匯出錯誤", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void UiTimer_Tick(object? sender, EventArgs e)
    {
        DrainPendingQueue(rebuildAll: false);
        UpdateSummaryLabel("掃描中");
    }

    private void Grid_ColumnHeaderMouseClick(object? sender, DataGridViewCellMouseEventArgs e)
    {
        if (e.ColumnIndex < 0)
        {
            return;
        }

        if (_sortColumnIndex == e.ColumnIndex)
        {
            _sortOrder = _sortOrder == SortOrder.Ascending ? SortOrder.Descending : SortOrder.Ascending;
        }
        else
        {
            _sortColumnIndex = e.ColumnIndex;
            _sortOrder = SortOrder.Ascending;
        }

        RebuildGridRows();
    }

    private void MainForm_FormClosing(object? sender, FormClosingEventArgs e)
    {
        _uiTimer.Stop();
        _scanCts?.Cancel();
    }

    private void ResetForNewScan(int totalTargets)
    {
        while (_pendingQueue.TryDequeue(out _))
        {
        }

        _allResults.Clear();
        _grid.Rows.Clear();

        _totalTargets = totalTargets;
        _scannedCount = 0;
        _port445OpenCount = 0;
        _smb1EnabledCount = 0;

        _progressBar.Minimum = 0;
        _progressBar.Maximum = Math.Max(1, totalTargets);
        _progressBar.Value = 0;

        UpdateSummaryLabel("掃描中");
    }

    private void SetScanningUiState(bool scanning)
    {
        _isScanning = scanning;
        _txtTarget.Enabled = !scanning;
        _numTimeout.Enabled = !scanning;
        _numConcurrency.Enabled = !scanning;
        _btnStart.Enabled = !scanning;
        _btnStop.Enabled = scanning;
        UpdateExportButtonState();
    }

    private void UpdateExportButtonState()
    {
        _btnExport.Enabled = !_isScanning && _grid.Rows.Count > 0;
    }

    private void DrainPendingQueue(bool rebuildAll)
    {
        if (_pendingQueue.IsEmpty)
        {
            return;
        }

        var batch = new List<ScanResult>();
        while (_pendingQueue.TryDequeue(out ScanResult? item))
        {
            _allResults.Add(item);
            _scannedCount++;
            if (item.Port445Status == PortStatus.Open)
            {
                _port445OpenCount++;
            }

            if (item.Smb1Status == Smb1Status.Enabled)
            {
                _smb1EnabledCount++;
            }

            batch.Add(item);
        }

        _progressBar.Value = Math.Min(_progressBar.Maximum, _scannedCount);

        if (rebuildAll)
        {
            RebuildGridRows();
            return;
        }

        ScanFilterMode filter = GetSelectedFilterMode();
        foreach (ScanResult r in batch)
        {
            if (MatchesFilter(r, filter))
            {
                AddGridRow(r);
            }
        }
    }

    private void RebuildGridRows()
    {
        ScanFilterMode filter = GetSelectedFilterMode();
        IEnumerable<ScanResult> filtered = _allResults.Where(r => MatchesFilter(r, filter));
        List<ScanResult> sorted = SortResults(filtered).ToList();

        _grid.SuspendLayout();
        try
        {
            _grid.Rows.Clear();
            foreach (ScanResult r in sorted)
            {
                AddGridRow(r);
            }

            UpdateSortGlyphs();
        }
        finally
        {
            _grid.ResumeLayout();
        }
    }

    private void AddGridRow(ScanResult r)
    {
        int rowIndex = _grid.Rows.Add(
            r.IpString,
            r.Hostname,
            r.Port445Display,
            r.Smb1Display,
            r.Smb2Or3Display,
            r.ResponseTimeDisplay,
            r.Notes);

        DataGridViewRow row = _grid.Rows[rowIndex];
        row.Tag = r;

        if (r.Smb1Status == Smb1Status.Enabled)
        {
            row.DefaultCellStyle.BackColor = Color.FromArgb(255, 226, 226);
            row.Cells[3].Style.ForeColor = Color.DarkRed;
            row.Cells[3].Style.Font = new Font(_grid.Font, FontStyle.Bold);
        }
        else if (r.Port445Status == PortStatus.Open && r.Smb1Status == Smb1Status.Disabled)
        {
            row.Cells[3].Style.ForeColor = Color.DarkGreen;
        }
        else if (r.Port445Status != PortStatus.Open)
        {
            row.DefaultCellStyle.ForeColor = Color.DimGray;
        }
    }

    private void UpdateSortGlyphs()
    {
        foreach (DataGridViewColumn col in _grid.Columns)
        {
            col.HeaderCell.SortGlyphDirection = col.Index == _sortColumnIndex
                ? _sortOrder
                : SortOrder.None;
        }
    }

    private IEnumerable<ScanResult> SortResults(IEnumerable<ScanResult> source)
    {
        bool desc = _sortOrder == SortOrder.Descending;

        return _sortColumnIndex switch
        {
            0 => desc ? source.OrderByDescending(r => r.IpNumeric) : source.OrderBy(r => r.IpNumeric),
            1 => desc
                ? source.OrderByDescending(r => r.Hostname, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.IpNumeric)
                : source.OrderBy(r => r.Hostname, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.IpNumeric),
            2 => desc
                ? source.OrderByDescending(r => r.Port445Display, StringComparer.Ordinal).ThenBy(r => r.IpNumeric)
                : source.OrderBy(r => r.Port445Display, StringComparer.Ordinal).ThenBy(r => r.IpNumeric),
            3 => desc
                ? source.OrderByDescending(r => r.Smb1Display, StringComparer.Ordinal).ThenBy(r => r.IpNumeric)
                : source.OrderBy(r => r.Smb1Display, StringComparer.Ordinal).ThenBy(r => r.IpNumeric),
            4 => desc
                ? source.OrderByDescending(r => r.Smb2Or3Display, StringComparer.Ordinal).ThenBy(r => r.IpNumeric)
                : source.OrderBy(r => r.Smb2Or3Display, StringComparer.Ordinal).ThenBy(r => r.IpNumeric),
            5 => desc
                ? source.OrderByDescending(r => r.ResponseTimeMs ?? -1L).ThenBy(r => r.IpNumeric)
                : source.OrderBy(r => r.ResponseTimeMs ?? long.MaxValue).ThenBy(r => r.IpNumeric),
            6 => desc
                ? source.OrderByDescending(r => r.Notes, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.IpNumeric)
                : source.OrderBy(r => r.Notes, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.IpNumeric),
            _ => source.OrderBy(r => r.IpNumeric)
        };
    }

    private List<ScanResult> GetCurrentlyDisplayedResults()
    {
        var list = new List<ScanResult>(_grid.Rows.Count);
        foreach (DataGridViewRow row in _grid.Rows)
        {
            if (row.Tag is ScanResult result)
            {
                list.Add(result);
            }
        }

        return list;
    }

    private ScanFilterMode GetSelectedFilterMode() => _cmbFilter.SelectedIndex switch
    {
        1 => ScanFilterMode.Smb1EnabledOnly,
        2 => ScanFilterMode.All,
        _ => ScanFilterMode.Port445OpenOnly
    };

    private static bool MatchesFilter(ScanResult result, ScanFilterMode filter) => filter switch
    {
        ScanFilterMode.Port445OpenOnly => result.Port445Status == PortStatus.Open,
        ScanFilterMode.Smb1EnabledOnly => result.Port445Status == PortStatus.Open && result.Smb1Status == Smb1Status.Enabled,
        _ => true
    };

    private void UpdateSummaryLabel(string stateText)
    {
        _lblSummary.Text = $"{stateText}  |  進度: {_scannedCount} / {_totalTargets}  |  Port 445 開啟: {_port445OpenCount}  |  SMB 1.0 開啟: {_smb1EnabledCount}";
    }

    private static Icon? TryLoadAppIcon()
    {
        try
        {
            using Stream? stream = typeof(MainForm).Assembly.GetManifestResourceStream("Smb1Scanner.Assets.app.ico");
            if (stream is not null)
            {
                return new Icon(stream);
            }

            return Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        }
        catch
        {
            return null;
        }
    }

    private sealed class DoubleBufferedDataGridView : DataGridView
    {
        public DoubleBufferedDataGridView()
        {
            DoubleBuffered = true;
        }
    }
}
