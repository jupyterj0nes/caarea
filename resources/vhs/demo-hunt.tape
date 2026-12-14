# The recording behind resources/demo-hunt.gif. `vhs demo-hunt.tape` writes demo-hunt.mp4;
# the GIF is the title card held for 2.5 s, then 18 s of the recording from 0.4 s:
#
#   ffmpeg -loop 1 -t 2.5 -i demo-hunt-card.png -ss 0.4 -t 18 -i demo-hunt.mp4 -filter_complex \
#     "[0:v]fps=10,format=rgb24[a];[1:v]fps=10,format=rgb24[b];[a][b]concat=n=2:v=1,split[x][y];[x]palettegen=max_colors=128:stats_mode=diff[p];[y][p]paletteuse=dither=none:diff_mode=rectangle" \
#     -loop 0 ../demo-hunt.gif
#
# <evidence dir> holds the two lab hosts as folders (or links to them): dev-srv01, the files
# of a Windows Server triage, and leo-lnx01, an Ubuntu host.
Output demo-hunt.mp4
Set Shell "pwsh"
Set FontSize 15
Set Width 1240
Set Height 880
Set Padding 20
Set Framerate 10
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Hide
Type `$env:Path += ';<caarea dir>'; cd <evidence dir>; Remove-Item lab*.csv -ea 0; function prompt { "PS rangeforge> " }; clear`
Enter
Sleep 1500ms
Show
Sleep 800ms
Type "caarea -d .\dev-srv01 -d .\leo-lnx01 -o lab.csv --hunt"
Sleep 700ms
Enter
Sleep 18s
