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

def "nu-complete colorhash jobs" [] {
    [1 2 4 8 16 32 64 128 256] | each { into string }
}

# Combine files and directory trees into one BLAKE3 fingerprint.
extern colorhash [
    --exclude(-x): string                  # Exclude matching entries (repeatable)
    --export(-o): path                   # Export PNG or SVG (repeatable)
    --jobs(-j): int@"nu-complete colorhash jobs" # Worker threads (1-256)
    --code(-c)                           # Print the hexadecimal digest
    --quiet(-q)                          # Hide the spinner and suppress the pattern when exporting
    --help(-h)                           # Show help
    --version(-V)                        # Show version
    ...paths: path                       # Files and directory trees
]
