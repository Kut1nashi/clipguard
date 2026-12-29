package main

import (
	"os"

	"github.com/Kut1nashi/clipguard/internal/cli"
	"github.com/Kut1nashi/clipguard/internal/clipboard"
)

func main() {
	code := cli.Run(os.Args[1:], cli.Deps{
		Stdin:     os.Stdin,
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
		Clipboard: clipboard.NewSystem(),
	})
	os.Exit(code)
}
