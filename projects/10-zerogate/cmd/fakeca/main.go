// Command fakeca makes the certificates for examples/zerogate-tls.json. It is only for tests. A company
// has a real CA for this, and keeps its key in a safe place.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeca"
)

func main() {
	folder := flag.String("folder", "demo-certs", "here, the files will be")
	flag.Parse()
	if err := fakeca.WriteDemo(*folder); err != nil {
		fmt.Fprintln(os.Stderr, "fakeca:", err)
		os.Exit(1)
	}
	fmt.Println("fakeca: the certificates are in", *folder)
}
