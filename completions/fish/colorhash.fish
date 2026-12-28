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

function __colorhash_images
    set -l token (string replace -r '^--export=' '' -- (commandline -ct))
    complete -C "__colorhash_path $token" | string match -ri --entire '^.*(?:/|\.png|\.svg)(?:\t.*)?$'
end

complete -c colorhash -s x -l exclude -r -F -d 'Exclude matching entries (repeatable)'
complete -c colorhash -s o -l export -x -a '(__colorhash_images)' -d 'Export PNG or SVG (repeatable)'
complete -c colorhash -s j -l jobs -x -a '1 2 4 8 16 32 64 128 256' -d 'Worker threads (1-256)'
complete -c colorhash -s c -l code -d 'Print the hexadecimal digest'
complete -c colorhash -s q -l quiet -d 'Hide the spinner and suppress the pattern when exporting'
complete -c colorhash -s h -l help -d 'Show help'
complete -c colorhash -s V -l version -d 'Show version'
