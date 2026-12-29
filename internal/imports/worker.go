package imports

import (
	"context"
	"errors"
)

// ErrNoAnswer means that the package server could not be reached several times in a row.
// The caller knows how to find out if the lab still exists.
var ErrNoAnswer = errors.New("the package server does not answer")

// Prepare builds the container with pip and gets the list of PyPI's names. It is slow only
// the first time.
func (w *Worker) Prepare(ctx context.Context) error { return errors.New("not written yet") }

// Run looks for requests until ctx ends, and then returns context.Cause(ctx). Only one
// Worker at a time can run for a lab.
func (w *Worker) Run(ctx context.Context) error { return errors.New("not written yet") }
