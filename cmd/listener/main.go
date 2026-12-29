// listener writes down the tokens that reach this machine:
//
//	listener serve ZONE ADDRESS   listen, and answer DNS for ZONE with ADDRESS
//	listener export [RUN_ID]      print what arrived for one run, as JSON
//
// An SSH key can be limited to the second form, in authorized_keys:
//
//	restrict,command="/usr/local/bin/listener export" ssh-ed25519 ...
//
// sshd then ignores the command that the client asked for, but puts it in
// SSH_ORIGINAL_COMMAND. All of it must be one run ID: ssh LISTENER a1b2c3d4
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/itayporezky/no-way-out/internal/listener"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "listener:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 3 && args[0] == "serve":
		address, err := netip.ParseAddr(args[2])
		if err != nil || !address.Is4() {
			return errors.New("ADDRESS must be an IPv4 address")
		}
		return listener.Serve(strings.ToLower(strings.Trim(args[1], ".")), address)
	case len(args) == 2 && args[0] == "export":
		return export(args[1])
	case len(args) == 1 && args[0] == "export":
		return export(os.Getenv("SSH_ORIGINAL_COMMAND"))
	}
	return errors.New("usage: listener serve ZONE ADDRESS | listener export [RUN_ID]")
}

func export(runID string) error {
	arrivals, err := listener.Export(listener.File, runID)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(arrivals)
}
