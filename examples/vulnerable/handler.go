package main

import (
	"os/exec"
)

func run(cmd string) {
	exec.Command(cmd)
}

func handle(q string) {
	eval(q)
}
