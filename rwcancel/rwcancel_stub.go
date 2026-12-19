//go:build windows || wasm || plan9 || tamago || haiku

// SPDX-License-Identifier: MIT

package rwcancel

type RWCancel struct{}

func (*RWCancel) Cancel() {}
