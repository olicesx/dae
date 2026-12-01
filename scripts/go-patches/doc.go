//go:build gopatches

// Package gopatches pins the behavior dae needs from the standard-library
// patches in this directory. It is compiled only with the gopatches tag and
// only by `make check-go-patches`, which supplies the patched standard library
// through a build overlay. Without the overlay these tests fail, which is the
// point: they are the proof that a patch still does what dae relies on.
package gopatches
