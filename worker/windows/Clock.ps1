function New-WorkerClock {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    @{
        Elapsed = { $watch.Elapsed.TotalSeconds }.GetNewClosure()
        Utc = { [DateTime]::UtcNow }
        Wait = {
            param([double] $Seconds)
            while ($Seconds -gt 0) {
                $part = [Math]::Min(60, $Seconds)
                Start-Sleep -Milliseconds ([int][Math]::Ceiling(1000 * $part))
                $Seconds -= $part
            }
        }
    }
}
