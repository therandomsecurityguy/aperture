// fake-mcp-server is a cross-platform test helper: reads JSON-RPC lines
// on stdin and emits a canned result per line (or the contents of
// FAKE_MCP_RESPONSE when set). Replaces /bin/sh fixtures so the proxy
// tests run on Windows too.
package main

import (
	"bufio"
	"fmt"
	"os"
)

func main() {
	response := os.Getenv("FAKE_MCP_RESPONSE")
	if response == "" {
		response = `{"jsonrpc":"2.0","id":1,"result":{"forwarded":true}}`
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		fmt.Println(response)
	}
}
