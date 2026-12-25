// Prints every symbol netdoc draws, and a few others, at the start of a row, inside a row, dimmed and in a run.
package main

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func main() {
	h := windows.Handle(os.Stdout.Fd())
	var mode uint32
	_ = windows.GetConsoleMode(h, &mode)
	_ = windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	fmt.Print("\x1b[2J\x1b[H")
	n := 0
	for _, r := range "⊘·–’…›←↑→↓─━│┃┊┏┓└┗┛├┝┣┥┫╌╭╮╯╰▸▹◆○●✓✗⠋⣿ ◦◌∅Øø⌀¬□▫◇≠×∙•∘⊖⊗◯∕⁄÷" {
		if r == ' ' {
			fmt.Print("\n\nothers:\n")
			n = 0
			continue
		}
		fmt.Printf("%04X  %c tcp ab %c cd \x1b[2m  %c\x1b[0m d %c%c%c ", r, r, r, r, r, r, r)
		if n++; n%4 == 0 {
			fmt.Println()
		}
	}
	time.Sleep(time.Hour)
}
