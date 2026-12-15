package main

import "testing"

// Temporary: proves that a failing unit test turns `all green` red. Reverted in the next commit.
func TestCIGateControl(t *testing.T) { t.Fatal("deliberate failure: CI gate control") }
