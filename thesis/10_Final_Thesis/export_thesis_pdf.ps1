$ErrorActionPreference = "Stop"

$docxPath = "D:\SecurePAM_Thesis\10_Final_Thesis\SecurePAM_MTech_Thesis.docx"
$pdfPath  = "D:\SecurePAM_Thesis\10_Final_Thesis\SecurePAM_MTech_Thesis.pdf"

Write-Host "Opening Word COM Automation to update TOC/LOF/LOT fields and export PDF..."
$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0

try {
    $doc = $word.Documents.Open($docxPath)
    $doc.Repaginate()

    # Update all story fields (SEQ captions, PAGE numbers, etc.)
    foreach ($story in $doc.StoryRanges) {
        $story.Fields.Update() | Out-Null
    }
    $doc.Fields.Update() | Out-Null

    # Explicitly update every Table of Contents and Table of Figures/Tables
    foreach ($toc in $doc.TablesOfContents) {
        $toc.Update()
    }
    foreach ($tof in $doc.TablesOfFigures) {
        $tof.Update()
    }

    # Repaginate once more after TOC/LOF/LOT expansion and re-update page numbers
    $doc.Repaginate()
    foreach ($toc in $doc.TablesOfContents) {
        $toc.UpdatePageNumbers()
    }
    foreach ($tof in $doc.TablesOfFigures) {
        $tof.UpdatePageNumbers()
    }

    $doc.Save()

    # Export as PDF with Heading Bookmarks (wdExportFormatPDF = 17, wdExportCreateHeadingBookmarks = 1)
    $doc.ExportAsFixedFormat(
        $pdfPath,
        17,
        $false,
        0,
        0,
        1,
        1,
        0,
        $true,
        $true,
        1,
        $true,
        $true,
        $false
    )

    $pages = $doc.ComputeStatistics(2) # wdStatisticPages = 2
    $words = $doc.ComputeStatistics(0) # wdStatisticWords = 0
    Write-Host "PASS Exported PDF: $pdfPath"
    Write-Host "STATS Pages=$pages Words=$words"
    $doc.Close($false)
}
finally {
    $word.Quit()
    [System.Runtime.Interopservices.Marshal]::ReleaseComObject($word) | Out-Null
}
