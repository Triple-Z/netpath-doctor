# Charm VHS script — re-record the NetPath-Doctor terminal demo.
#
#   brew install vhs        # https://github.com/charmbracelet/vhs
#   vhs docs/assets/demo.tape
#
# It writes docs/assets/demo.gif. The vector screenshot committed next to this
# file (docs/assets/demo-topology.svg) is a hand-authored, resolution
# independent rendering of the same run, so it stays sharp on any display and
# needs no external font; re-record this tape whenever the output format
# changes and refresh the SVG by hand if the shape of the report changed.
#
# The report you get depends on the machine: to reproduce the "fake-IP TUN
# swallows SSH" picture you need a Clash/Mihomo (or Surge) fake-IP TUN active
# and no DIRECT rule for github.com:22. Output language follows --lang /
# NETPATH_LANG / LANG; force English with `export NETPATH_LANG=en` before
# recording.

Output docs/assets/demo.gif

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set LetterSpacing 0
Set LineHeight 1.2
Set Width 1200
Set Height 1400
Set Padding 24
Set Margin 0
Set Framerate 30
Set PlaybackSpeed 1.0
Set TypingSpeed 45ms
Set CursorBlink true

# GitHub dark, so the recording matches the committed SVG.
Set Theme {
  "background": "#0d1117",
  "foreground": "#c9d1d9",
  "cursor": "#c9d1d9",
  "selection": "#264f78",
  "black": "#484f58",
  "red": "#ff7b72",
  "green": "#56d364",
  "yellow": "#e3b341",
  "blue": "#58a6ff",
  "magenta": "#bc8cff",
  "cyan": "#39c5cf",
  "white": "#b1bac4",
  "brightBlack": "#6e7681",
  "brightRed": "#ffa198",
  "brightGreen": "#56d364",
  "brightYellow": "#e3b341",
  "brightBlue": "#79c0ff",
  "brightMagenta": "#d2a8ff",
  "brightCyan": "#56d4dd",
  "brightWhite": "#f0f6fc"
}

Hide
Type "clear" Enter
Show

Sleep 500ms
Type "netpath-doctor github.com:22"
Sleep 400ms
Enter

# The run itself takes ~8s: DNS, route, TCP and then the full --timeout wait
# for the SSH banner that never arrives.
Sleep 12s

# Keep the final frame on screen long enough to read.
Sleep 4s
