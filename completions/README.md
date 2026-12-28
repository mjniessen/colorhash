# colorhash shell completions

Extract the archive, open the `completions` directory and follow the section for your shell. Make sure `colorhash` is on your PATH. Run the commands in your interactive shell.

## Bash 4 or later

```bash
mkdir -p ~/.local/share/bash-completion/completions
cp bash/colorhash ~/.local/share/bash-completion/completions/
source ~/.local/share/bash-completion/completions/colorhash
```

With bash-completion enabled the file loads automatically in new sessions. Otherwise add the source line to `~/.bashrc`.

## Fish

```fish
mkdir -p ~/.config/fish/completions
cp fish/colorhash.fish ~/.config/fish/completions/
source ~/.config/fish/completions/colorhash.fish
```

## PowerShell 7

```powershell
$dir = Split-Path -Parent $PROFILE
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Copy-Item ./powershell/colorhash.ps1 $dir
. (Join-Path $dir 'colorhash.ps1')
```

For future sessions add this line to your PowerShell profile.

```powershell
. "$PSScriptRoot/colorhash.ps1"
```

## Nushell

```nu
cp nushell/colorhash.nu $nu.default-config-dir
```

Add `source colorhash.nu` to `config.nu` in the same directory and restart Nushell. Run `config nu` to edit the file. Nushell uses its built-in path completion for export destinations, so other file types may appear. Choose a .png or .svg filename. Use `^colorhash --help` to see help directly from the executable.

## Zsh

```zsh
mkdir -p ~/.zfunc
cp zsh/_colorhash ~/.zfunc/
```

Add these lines to `~/.zshrc`. If you already initialize completion, put the fpath line before your existing compinit call and skip the last two lines.

```zsh
fpath=(~/.zfunc $fpath)
autoload -Uz compinit
compinit
```

## Try it

Type `colorhash --ex` and press Tab to see `--exclude` and `--export`. Press Tab after a space following an input path to add another input. Quote exclusion globs to pass them through to colorhash.

```sh
colorhash -x '*.tmp' -x '.git' -j 4 -o fingerprint.svg src tests
```

The example assumes that src and tests exist. Suggested worker counts are shortcuts. Any integer from 1 through 256 is valid.
