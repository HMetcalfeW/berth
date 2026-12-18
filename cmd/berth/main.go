// Command berth manages the standalone Apple Silicon single-node Kubernetes VM lifecycle.
package main

import (
	"context"
	"os"
)

var version = "0.1.0-dev"

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, defaultDeps(os.Stderr)))
}
