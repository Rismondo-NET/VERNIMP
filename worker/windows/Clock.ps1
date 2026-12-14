function New-WorkerClock {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    @{
        Elapsed = { $watch.Elapsed.TotalSeconds }.GetNewClosure()
        Utc = { [DateTime]::UtcNow }
        Wait = {
            param([double] $Seconds)
            while ($Seconds -gt 0) {
                # Both doubles: Min(60, x) binds Min(Int32, Int32), and a fraction would round to 0.
                $part = [Math]::Min([double]60, $Seconds)
                Start-Sleep -Milliseconds ([int][Math]::Ceiling(1000 * $part))
                $Seconds -= $part
            }
        }
    }
}
