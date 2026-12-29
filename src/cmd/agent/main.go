package main

import (
	"os"

	"github.com/webappsgo/postelyra/src/agent"
)

var (
	version = "dev"
	commitID = "unknown"
	buildEpoch = "0"
)

func main() {
	_ = commitID
	_ = buildEpoch
	os.Exit(agent.Run(os.Args[1:], os.Stdout, os.Stderr, version))
}
