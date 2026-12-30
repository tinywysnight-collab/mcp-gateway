// Command demo-init generates disposable loopback credentials outside the repository.
package main

import (
	"flag"
	"fmt"
	"os"

	"example.com/mcp-gateway/internal/demokit"
)

func main() {
	dir := flag.String("out", "", "empty private output directory")
	fixtures := flag.String("review", "review", "path to the reviewed fixtures")
	flag.Parse()
	if *dir == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := demokit.Generate(*dir, *fixtures, demokit.DefaultPorts()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Demo settings ready. Credentials expire with the local certificates in 24 hours.")
	fmt.Println("Start Gateway in local development mode with: MCP_GATEWAY_LOCAL_AUTH=development gateway --auth-mode=local")
}
