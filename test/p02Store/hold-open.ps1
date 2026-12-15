# Used by test/p02Store.test.ts (i): a real reader. Opens the file for reading with the given FileShare,
# prints "open", and keeps it open until a line arrives on stdin. Changes nothing.
param([string]$Path, [string]$Share)
$f = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]$Share)
[Console]::Out.WriteLine("open")
[Console]::Out.Flush()
[void][Console]::In.ReadLine()
$f.Close()
[Console]::Out.WriteLine("closed")
