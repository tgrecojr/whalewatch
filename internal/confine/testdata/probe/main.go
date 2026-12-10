// Command probe stands in for a tool in the tests of confinement. It tries each
// thing it is asked to and says how that went, one line for each.
//
// Usage: probe WHAT=TARGET...
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	for _, argument := range os.Args[1:] {
		what, target, _ := strings.Cut(argument, "=")
		fmt.Printf("%s %s\n", argument, outcome(try(what, target)))
	}
}

func outcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "denied"
	}
	return "error: " + err.Error()
}

func try(what, target string) error {
	switch what {
	case "read":
		_, err := os.ReadFile(target)
		return err
	case "list":
		_, err := os.ReadDir(target)
		return err
	case "write":
		return os.WriteFile(target, []byte("written"), 0o600)
	case "remove":
		return os.Remove(target)
	case "exec":
		return exec.Command(target).Run()
	case "connect":
		conn, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			return err
		}
		return conn.Close()
	case "listen":
		listener, err := net.Listen("tcp", target)
		if err != nil {
			return err
		}
		return listener.Close()
	case "mptcp":
		// What Go asks for by default is the kernel's choice; this asks outright.
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 262) // IPPROTO_MPTCP
		if err != nil {
			return err
		}
		return syscall.Close(fd)
	case "unix":
		listener, err := net.Listen("unix", target)
		if err != nil {
			return err
		}
		return listener.Close()
	case "udp":
		conn, err := net.Dial("udp", target)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		_, err = conn.Write([]byte("x"))
		return err
	case "signal":
		pid, err := strconv.Atoi(target)
		if err != nil {
			return err
		}
		return syscall.Kill(pid, 0)
	}
	return errors.New("no such probe")
}
