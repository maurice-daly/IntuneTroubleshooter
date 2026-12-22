function New-ITEvidence {
    <#
    .SYNOPSIS
        Makes an Evidence object, as findings carry it, from a normalised event.
    .DESCRIPTION
        Evidence points back to where an event came from: the package-relative file, the record within it, the time as
        written, and the message as the excerpt. With -MaxExcerpt, longer excerpts are cut and say so. Timestamp is UTC,
        except when TimeBasis is Unknown: then it is the device-local time as written.
        For event log records, which have no message text, the excerpt lists the event ID and named data fields.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    [OutputType('IntuneTroubleshooter.Evidence')]
    param(
        [Parameter(Mandatory, ValueFromPipeline)] $InputObject,
        [ValidateRange(0, [int]::MaxValue)][int] $MaxExcerpt = 0
    )
    process {
        $excerpt = $InputObject.Message
        if ($null -eq $excerpt -and $InputObject.Data -is [System.Collections.IDictionary] -and $InputObject.Data.Contains('Fields')) {
            $parts = foreach ($field in $InputObject.Data['Fields'].GetEnumerator()) { "$($field.Key)=$($field.Value)" }
            $excerpt = "Event $($InputObject.Data['EventID']): " + ($parts -join '; ')
        }
        if ($MaxExcerpt -gt 0 -and $null -ne $excerpt -and $excerpt.Length -gt $MaxExcerpt) {
            $excerpt = $excerpt.Substring(0, $MaxExcerpt) + " [cut: $($excerpt.Length) characters in total]"
        }
        [pscustomobject]@{
            PSTypeName    = 'IntuneTroubleshooter.Evidence'
            SourceFile    = $InputObject.SourceFile
            Record        = $InputObject.Record
            Timestamp     = $(if ($null -ne $InputObject.TimestampUtc) { $InputObject.TimestampUtc } else { $InputObject.LocalTimestamp })
            TimeBasis     = $InputObject.TimeBasis
            EventId       = $InputObject.EventId
            CorrelationId = $InputObject.CorrelationId
            Excerpt       = $excerpt
        }
    }
}
