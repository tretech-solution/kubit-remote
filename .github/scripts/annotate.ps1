# Publishes text as GitHub annotations (public through the checks API, unlike the job log).
# Usage: annotate.ps1 -Level error|warning|notice -Title "..." -Path file.txt
param(
    [Parameter(Mandatory = $true)] [ValidateSet('error', 'warning', 'notice')] [string] $Level,
    [Parameter(Mandatory = $true)] [string] $Title,
    [Parameter(Mandatory = $true)] [string] $Path,
    [int] $MaxChunks = 9,
    [int] $ChunkChars = 6000
)
if (-not (Test-Path $Path)) { return }
$text = (Get-Content $Path -Raw)
if ([string]::IsNullOrWhiteSpace($text)) { return }
$chunks = [Math]::Min($MaxChunks, [Math]::Ceiling($text.Length / $ChunkChars))
for ($i = 0; $i -lt $chunks; $i++) {
    $part = $text.Substring($i * $ChunkChars, [Math]::Min($ChunkChars, $text.Length - $i * $ChunkChars))
    $enc = $part.Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
    Write-Output ("::{0} title={1} ({2}/{3})::{4}" -f $Level, $Title, ($i + 1), $chunks, $enc)
}
