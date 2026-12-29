package main

import (
	"context"
	"fmt"
	"os"

	"github.com/webappsgo/postelyra/src/app"
	"github.com/webappsgo/postelyra/src/config"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "mailpipe" {
		if err := app.RunMailPipe(os.Args[2:], os.Stdin); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", os.Args[0], err)
			os.Exit(app.ExitCode(err))
		}
		return
	}
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", os.Args[0], err)
		os.Exit(2)
	}
	cfg.Version = Version
	cfg.CommitID = CommitID
	cfg.BuildEpoch = BuildEpoch
	cfg.OfficialSite = OfficialSite

	if err := app.Run(context.Background(), cfg); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", os.Args[0], err)
		os.Exit(app.ExitCode(err))
	}
}
