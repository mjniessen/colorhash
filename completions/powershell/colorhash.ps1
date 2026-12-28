# Copyright   ▘ (c) 2024
#      ▛▛▌ ▌▛▌▌█▌▛▘▛▘█▌▛▌   ▛▘▛▌▛▛▌
# -=   ▌▌▌▙▌▌▌▌▙▖▄▌▄▌▙▖▌▌ ▗ ▙▖▙▌▌▌▌   =-
# Maurice J Niessen <info@mjniessen.com>
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

Register-ArgumentCompleter -Native -CommandName colorhash -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $options = [ordered]@{
        '-x --exclude' = 'Exclude matching entries (repeatable)'
        '-o --export'  = 'Export PNG or SVG (repeatable)'
        '-j --jobs'    = 'Worker threads (1-256)'
        '-c --code'    = 'Print the hexadecimal digest'
        '-q --quiet'   = 'Hide the spinner and suppress the pattern when exporting'
        '-h --help'    = 'Show help'
        '-V --version' = 'Show version'
    }
    $prior = @($commandAst.CommandElements | Where-Object {
        $_.Extent.EndOffset -le ($cursorPosition - $wordToComplete.Length)
    } | ForEach-Object { $_.Extent.Text })
    $previous = $prior[-1]
    $prefix = ''
    $literal = $prior -contains '--'
    if ($literal) {
        $previous = ''
    } elseif ($wordToComplete -cmatch '^(--export|--exclude|--jobs)=(.*)$') {
        $previous = $Matches[1]
        $prefix = "$previous="
        $wordToComplete = $Matches[2]
    }
    if ($previous -cin '-j','--jobs') {
        foreach ($n in 1,2,4,8,16,32,64,128,256) {
            if ("$n".StartsWith($wordToComplete)) {
                [System.Management.Automation.CompletionResult]::new(
                    "$prefix$n", "$n", 'ParameterValue', "$n worker threads")
            }
        }
        return
    }
    if (!$literal -and !$prefix -and $wordToComplete.StartsWith('-') -and
        $previous -cnotin '-x','--exclude','-o','--export') {
        foreach ($pair in $options.Keys) {
            foreach ($flag in $pair.Split(' ')) {
                if ($flag.StartsWith($wordToComplete, [StringComparison]::Ordinal)) {
                    [System.Management.Automation.CompletionResult]::new(
                        $flag, $flag, 'ParameterName', $options[$pair])
                }
            }
        }
        return
    }
    foreach ($file in [System.Management.Automation.CompletionCompleters]::CompleteFilename($wordToComplete)) {
        if ($previous -cin '-o','--export' -and $file.ResultType -ne 'ProviderContainer' -and
            $file.ListItemText -notmatch '\.(png|svg)$') { continue }
        [System.Management.Automation.CompletionResult]::new(
            $prefix + $file.CompletionText, $file.ListItemText, $file.ResultType, $file.ToolTip)
    }
}
