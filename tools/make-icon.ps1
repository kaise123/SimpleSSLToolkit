# Draws the toolkit's icon (a white padlock on a blue tile) and writes it as a
# multi-size .ico. Run again only if the design changes:
#   powershell -File tools\make-icon.ps1
param([string]$Out = (Join-Path $PSScriptRoot '..\src\SimpleSSLToolkit.App\Assets\app.ico'))

Add-Type -AssemblyName System.Drawing

function New-RoundedRect([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    $path
}

function New-IconPng([int]$size) {
    $bitmap = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bitmap)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    $g.Clear([System.Drawing.Color]::Transparent)
    $s = [single]$size

    # Tile
    $tile = New-RoundedRect ($s * 0.04) ($s * 0.04) ($s * 0.92) ($s * 0.92) ($s * 0.2)
    $rect = New-Object System.Drawing.RectangleF 0, 0, $s, $s
    $fill = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, ([System.Drawing.Color]::FromArgb(255, 61, 132, 246)), ([System.Drawing.Color]::FromArgb(255, 24, 78, 196)), 90
    $g.FillPath($fill, $tile)

    $white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)

    # Shackle
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), ($s * 0.085)
    $g.DrawArc($pen, $s * 0.345, $s * 0.2, $s * 0.31, $s * 0.36, 180, 180)
    $g.DrawLine($pen, $s * 0.345, $s * 0.375, $s * 0.345, $s * 0.5)
    $g.DrawLine($pen, $s * 0.655, $s * 0.375, $s * 0.655, $s * 0.5)

    # Body
    $body = New-RoundedRect ($s * 0.25) ($s * 0.45) ($s * 0.5) ($s * 0.36) ($s * 0.07)
    $g.FillPath($white, $body)

    # Keyhole, left out at the smallest sizes where it would only be a smudge
    if ($size -ge 32) {
        $hole = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 30, 88, 205))
        $g.FillEllipse($hole, $s * 0.445, $s * 0.54, $s * 0.11, $s * 0.11)
        $g.FillRectangle($hole, $s * 0.48, $s * 0.6, $s * 0.04, $s * 0.12)
    }

    $g.Dispose()
    $stream = New-Object System.IO.MemoryStream
    $bitmap.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
    $bitmap.Dispose()
    , $stream.ToArray()
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$images = foreach ($size in $sizes) { , (New-IconPng $size) }

$file = New-Object System.IO.MemoryStream
$writer = New-Object System.IO.BinaryWriter $file
$writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $dimension = if ($sizes[$i] -ge 256) { 0 } else { $sizes[$i] }
    $writer.Write([byte]$dimension); $writer.Write([byte]$dimension)
    $writer.Write([byte]0); $writer.Write([byte]0)
    $writer.Write([uint16]1); $writer.Write([uint16]32)
    $writer.Write([uint32]$images[$i].Length); $writer.Write([uint32]$offset)
    $offset += $images[$i].Length
}
foreach ($image in $images) { $writer.Write([byte[]]$image) }
$writer.Flush()

$target = [System.IO.Path]::GetFullPath($Out)
[System.IO.File]::WriteAllBytes($target, $file.ToArray())
"Wrote $target ($($file.Length) bytes, sizes: $($sizes -join ', '))"
